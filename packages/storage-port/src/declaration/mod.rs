//! Closed `StorageIdentifier` member identifier, additive-versioned table-schema, transaction, and checkpoint form descriptors, storage boundary product wrappers, and static `StorageDeclaration` metadata with zero vendor leakage over [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], [`protocol_products::merkle_commitment`], and [`protocol_products::swarm_locators`].
//!
//! This leaf family-declaration folder sits at the root of `storage-port` with zero concrete, adapter, or vendor dependencies and owns the application's embedded crash-consistent transactional storage vocabulary consumed by `storage-port/{error,port,acceptance,call,port_substitute}`, implementing adapters (`adapter-storage-redb`), downstream storage consumers (`adapter-seed-host-owned`, `adapter-cas-filesystem`, `settings-catalogue`), and `plan-orchestrator`.
//! Every boundary product pairs a closed finite form descriptor computable strictly from plan parameters and `StorageDeclaration` with a private additive-versioned canonical byte encoding (`StorageEncodingVersion::V1` wire byte ahead of deterministic length-prefixed big-endian frames, carrying zero stored error objects, zero error codes, zero raw secret bytes, and zero `Debug`/`Display` identifier text), constructed exclusively through its `try_new` form encoder and validated exclusively through its `decode_receipt` conformance check.
//!
//! Requirements:
//! - `XA-03@v2`
//! - `SW-05@v2`
//!
//! Architectural surface and owned types:
//! - Width, count, ceiling, and domain-customization constants:
//!   - Framing and fixed digest widths:
//!     - `STORAGE_ENCODING_VERSION_TAG_BYTES` (`1`, single leading `u8` encoding-version discriminant ahead of every product frame without multi-byte endian ambiguity).
//!     - `STORAGE_BYTES64_WIDTH` (`64`, `512`-bit canonical key, integrity, commitment, and custody-slot reference width).
//!     - `STORAGE_PRESENCE_NONCE_BYTES` (`32`, `256`-bit interactive presence-confirmation nonce width inside single-use migration tickets).
//!     - `SINGLE_USE_CHECKPOINT_TICKET_ENCODED_BYTES` (`109`, exact fixed byte width `1 + 4 + 32 + 64 + 8` of a `StorageEncodingVersion::V1`-prefixed `SingleUseStorageCheckpointTicket` payload inside `SingleUseWrapper` from [`boundary_wrappers::single_use_wrapper`]).
//!   - Record, batch, and multi-homed index bounds:
//!     - `MIN_STORAGE_UNIX_MILLIS` (`1`, refusing zero uninitialized timestamps across transactions, records, and checkpoints).
//!     - `MAX_STORED_OBJECT_BYTES` (`17_179_869_184`, `16 GiB` per indexed CAS tarball or swarm ciphertext object ceiling preventing unchecked size inflation).
//!     - `MAX_TABLE_RECORD_VALUE_BYTES` (`4_096`, `4 KiB` per metadata, settings, consent-trace, or `< 4 KiB` `CT-JMT-512` state-view record payload because bulk tarballs and ciphertexts reside in content-addressed stores rather than transactional B-tree rows).
//!     - `MAX_LOCATORS_PER_CIPHERTEXT` (`8`, bounding multi-homed transport `SwarmLocatorProduct` attachments per `ciphertext_index` entry while supporting concurrent multi-transport sharing under `SW-05@v2`).
//!     - `MAX_HELD_SIDECARS_PER_CIPHERTEXT` (`16`, bounding per-live-parameter-set sidecar bindings recorded on one `ciphertext_index` entry).
//!     - `MAX_TRANSACTION_OPERATIONS` (`16`, with `MAX_TRANSACTION_OPERATIONS_U16 = 16`, bounding per-transaction atomic operation batches so worst-case request and snapshot response frames stay within `48 KiB`).
//!     - `MAX_SNAPSHOT_RETURNED_RECORDS` (`16`, matching `MAX_TRANSACTION_OPERATIONS` to bound per-call read-snapshot memory allocation).
//!     - `MAX_CHECKPOINT_TABLE_SCHEMAS` (`17`, matching `StorageTableSchemaForm::ALL.len()` so checkpoint requests enumerate at most every distinct table schema once).
//!   - Outer product encoding ceilings and `KMAC256` transcript framing constants:
//!     - `MAX_STORAGE_TRANSACTION_REQUEST_ENCODED_BYTES` (`49_152`, `48 KiB` outer versioned frame ceiling enclosing `MAX_TRANSACTION_OPERATIONS` typed operations and multi-homed locator views).
//!     - `MAX_STORAGE_TRANSACTION_RESPONSE_ENCODED_BYTES` (`49_152`, `48 KiB` outer versioned frame ceiling enclosing `MAX_SNAPSHOT_RETURNED_RECORDS` typed keyed records).
//!     - `MAX_STORAGE_CHECKPOINT_REQUEST_ENCODED_BYTES` (`4_096`, `4 KiB` outer versioned frame ceiling enclosing idempotency/fencing headers and up to `17` table-schema tags).
//!     - `MAX_STORAGE_CHECKPOINT_RESPONSE_ENCODED_BYTES` (`4_096`, `4 KiB` outer versioned frame ceiling enclosing checkpoint commitment and fencing receipts).
//!     - `STORAGE_PRODUCT_DIGEST_HEADER_BYTES` (`2`, `[product_kind.wire_code(), form_wire_code]`), `STORAGE_PRODUCT_DIGEST_LENGTH_PREFIX_BYTES` (`4`, target-width-independent `u32` little-endian length prefix), `MAX_STORAGE_DIGEST_CONTEXT_BYTES` (`16_370`, bounding caller context so the worst-case `65_532`-byte transcript `2 + 4 + 16_370 + 4 + 49_152` fits strictly inside `SecretWrapper`'s `65_536`-byte `MAX_DIGEST_CONTEXT_BYTE_LENGTH` from [`boundary_wrappers::secret_wrapper`] and `u32::MAX`), and `STORAGE_DECLARATION_KEYED_DIGEST_CUSTOMIZATION` (`b"chaintorrent.storage-port.digest.v1"`, non-empty `35`-byte `NIST SP 800-185` customization string isolating `storage-port` product fingerprints).
//! - Closed identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), each exposing `ALL`, total lowercase snake-case `const fn name(self) -> &'static str`, boundary text admission `try_from_name(name: &str) -> <Identifier>AdmissionReturn` (delegated by `TryFrom<&str>`), distinct nonzero `const fn wire_code(self) -> u8` (starting at `1_u8` with `0_u8` reserved and refused so zero-initialized or cleared memory never aliases a valid variant), and boundary wire-code admission `try_from_wire_code(wire_code: u8) -> <Identifier>AdmissionReturn` (delegated by `TryFrom<u8>`), where `<Identifier>AdmissionReturn = Result<<Identifier>, StorageDeclarationError>`:
//!   - `StorageDeclarationDomain` (`Domain`, `StorageMember`, `EncodingVersion`, `SchemaVersion`, `StoreRoot`, `BudgetDomain`, `TableId`, `HoldingKind`, `TransactionMode`, `IsolationLevel`, `RecordOperationKind`, `CheckpointOperationKind`, `InputSlot`, `InheritedProperty`, `FinalityMode`, `CrashRepetition`, `InnerBackingKind`, `CrossSlotRelation`, `ProductKind`, `TableSchemaForm`, `TransactionForm`, `TransactionResultForm`, `CheckpointForm`, `CheckpointResultForm`; wire codes `1_u8..=24_u8`) typing unknown-spelling and unknown-wire-code refusals without carrying closed-set domain names as text.
//!   - `StorageIdentifier` (`Redb`, spelling `"redb"`, wire code `1_u8`, with zero test-only or mock variant on the production member identifier) naming selectable `storage-port` adapter packages.
//!   - `StorageEncodingVersion` (`V1`, spelling `"v1"`, wire code `1_u8`) naming the additive leading byte of private canonical product encodings, and `StorageSchemaVersion` (`V1`, spelling `"v1"`, wire code `1_u8`, with `const fn is_within_retained_range(self, min_retained: Self, max_supported: Self) -> bool`) naming additive persisted table-schema versions preserved across upgrades (`XA-03@v2`).
//!   - `StorageRootIdentifier` (`Configuration`, `PlaintextCas`, `OwnedCiphertext`, `JobStore`, `LogsAndMetrics`, `Temporary`; spellings `"configuration"`, `"plaintext_cas"`, `"owned_ciphertext"`, `"job_store"`, `"logs_and_metrics"`, `"temporary"`, wire codes `1_u8..=6_u8`) naming all six repointable `ST-02` store roots for holder-scoped least-authority `StorageDeclaration` scoping and store-root migration checkpoints.
//!   - `StorageBudgetDomain` (`TransactionalMetadata`, `PlaintextCas`, `CiphertextStore`; spellings `"transactional_metadata"`, `"plaintext_cas"`, `"ciphertext_store"`, wire codes `1_u8..=3_u8`) separating ciphertext storage capacity budgets from plaintext CAS and transactional metadata budgets (`SW-05@v2`).
//!   - `StorageHoldingKind` (`Obligated`, `Voluntary`; spellings `"obligated"`, `"voluntary"`, wire codes `1_u8`, `2_u8`, with `const fn is_evictable(self) -> bool` returning `false` on `Obligated` and `true` on `Voluntary` and `const fn merge_retention(self, other: Self) -> Self` preserving `Obligated` whenever either input is `Obligated`) carrying `SW-05@v2` ciphertext holding reason as an owning identifier in storage records and comparisons.
//!   - `StorageTableId` (`Jobs`, `Resolutions`, `CiphertextIndex`, `CasIndex`, `Entitlements`, `Requests`, `Independence`, `StateViews`, `Settings`, `Health`, `ConsentTrace`; spellings `"jobs"`, `"resolutions"`, `"ciphertext_index"`, `"cas_index"`, `"entitlements"`, `"requests"`, `"independence"`, `"state_views"`, `"settings"`, `"health"`, `"consent_trace"`, wire codes `1_u8..=11_u8`):
//!     Exposes `const fn budget_domain(self) -> StorageBudgetDomain` (`CiphertextStore` for `CiphertextIndex`, `PlaintextCas` for `CasIndex`, `TransactionalMetadata` for the remaining nine tables) and `const fn store_root(self) -> StorageRootIdentifier` (`JobStore` for `Jobs`/`Resolutions`/`Requests`/`Independence`/`StateViews`, `OwnedCiphertext` for `CiphertextIndex`, `PlaintextCas` for `CasIndex`, `Configuration` for `Entitlements`/`Settings`/`ConsentTrace`, `LogsAndMetrics` for `Health`).
//!   - `StorageTransactionMode` (`ReadOnlySnapshot`, `ReadWriteAtomic`; spellings `"read_only_snapshot"`, `"read_write_atomic"`, wire codes `1_u8`, `2_u8`, with `const fn mutates_state(self) -> bool`), `StorageIsolationLevel` (`SnapshotSerializable`; spelling `"snapshot_serializable"`, wire code `1_u8`), and `StorageRecordOperationKind` (`GetByKey`, `RangeScan`, `UpsertRecord`, `CompareAndSwapRecord`, `DeleteByKey`; spellings `"get_by_key"`, `"range_scan"`, `"upsert_record"`, `"compare_and_swap_record"`, `"delete_by_key"`, wire codes `1_u8..=5_u8`, with `const fn is_mutation(self) -> bool`).
//!   - `StorageCheckpointOperationKind` (`CreateConsistentCheckpoint`, `VerifyCheckpointIntegrity`, `PrepareSchemaMigration`, `CommitSchemaMigration`, `RollbackToCheckpoint`; spellings `"create_consistent_checkpoint"`, `"verify_checkpoint_integrity"`, `"prepare_schema_migration"`, `"commit_schema_migration"`, `"rollback_to_checkpoint"`, wire codes `1_u8..=5_u8`, with `const fn mutates_state(self) -> bool` and `const fn requires_single_use_ticket(self) -> bool` returning `true` on `PrepareSchemaMigration` and `CommitSchemaMigration`).
//!   - `StorageInputSlot` (`TableSchemaSlot`, `TransactionRequestSlot`, `CheckpointRequestSlot`, `MigrationTicketSlot`; wire codes `1_u8..=4_u8`), `StorageInheritedProperty` (`TableSchema`, `TransactionMode`, `FencingRequirement`, `StoreRoot`, `SourceSchemaVersion`, `TargetSchemaVersion`, `CheckpointOperation`; wire codes `1_u8..=7_u8`), and `StorageProductKind` (`TransactionRequest`, `TransactionResponse`, `SingleUseCheckpointTicket`, `CheckpointRequest`, `CheckpointResponse`; wire codes `1_u8..=5_u8`).
//!   - `StorageFinalityMode` (`Compensable`, `Resumable`, `Terminal`; wire codes `1_u8..=3_u8`), `StorageCrashRepetitionBehavior` (`ReadOnlyIdempotent`, `AcidRollbackAndKeyIdempotent`; wire codes `1_u8`, `2_u8`), `StorageInnerBackingKind` (`None`, `ScopedFilesystem`; wire codes `1_u8`, `2_u8`), and `StorageCrossSlotRelation` (`TransactionOperationsMatchTableSchema`, `SeparateCasAndCiphertextBudgets`, `MigrationTicketMatchesCheckpointForm`, `CheckpointTablesWithinRetainedSchemaRange`, `ZeroRawSecretAndZeroErrorPersistence`; wire codes `1_u8..=5_u8`).
//! - Closed finite form descriptors (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), computable strictly from plan parameters and `StorageDeclaration` with zero runtime payload values, each exposing `ALL` in strictly ascending `Ord` and `wire_code` order, `const fn name(self) -> &'static str`, `try_from_name(name: &str) -> <Form>AdmissionReturn` (`TryFrom<&str>`), distinct nonzero `const fn wire_code(self) -> u8`, and `try_from_wire_code(wire_code: u8) -> <Form>AdmissionReturn` (`TryFrom<u8>`), plus `StorageFormInheritanceRule { pub inherited_property: StorageInheritedProperty, pub source_slot: StorageInputSlot }` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, returned in strictly ascending `Ord` static slices with zero repeated entries):
//!   - `StorageTableSchemaForm` (`ALL` of `17` variants, wire codes `1_u8..=17_u8`):
//!     - Content-addressed index variants: `CiphertextIndex { schema_version, scheme_id, locator_kind }` (over `CommitmentSchemeId` from [`protocol_products::merkle_commitment`] and `SwarmLocatorKind` from [`protocol_products::swarm_locators`], bound exclusively to `StorageBudgetDomain::CiphertextStore` and `StorageRootIdentifier::OwnedCiphertext` under `SW-05@v2`) and `CasIndex { schema_version }` (bound exclusively to `CommitmentSchemeId::CtMerkle512_4kV1`, `StorageBudgetDomain::PlaintextCas`, and `StorageRootIdentifier::PlaintextCas` under `SW-05@v2` and Option C1).
//!     - Identity-parameterized variants: `Entitlements { schema_version, entitlement_id_form }` (over `EntitlementIdFormDescriptor` from [`protocol_products::deployment_identity`]), `Settings { schema_version, principal_id_form }` (over `PrincipalIdFormDescriptor` from [`protocol_products::deployment_identity`]), and `ConsentTrace { schema_version, principal_id_form }`.
//!     - Transactional metadata variants: `Jobs { schema_version }`, `Resolutions { schema_version }`, `Requests { schema_version }`, `Independence { schema_version }`, `StateViews { schema_version }`, and `Health { schema_version }`.
//!     - Projections: `table_id`, `schema_version`, `budget_domain`, `store_root`, `commitment_scheme_id`, `locator_kind`, `principal_id_form`, and `entitlement_id_form`.
//!   - `StorageTransactionForm` (`ALL` of `51` variants, wire codes `1_u8..=51_u8`): `ReadSnapshot { table_schema }`, `AtomicWrite { table_schema }`, and `LeaseFencedAtomicWrite { table_schema }`, exposing `table_schema`, `mode`, `isolation_level`, and `requires_fencing_token`.
//!   - `StorageTransactionResultForm` (`ALL` of `51` variants, wire codes `1_u8..=51_u8`): `SnapshotRecords { table_schema }` and `CommittedWriteReceipt { table_schema, fenced }`, exposing `const fn from_request_form(request_form: StorageTransactionForm) -> Self`, `table_schema`, `mode`, `is_fenced`, and `const fn inherited_input_fields(self) -> &'static [StorageFormInheritanceRule]` (inheriting `TableSchema`, `TransactionMode`, and `FencingRequirement` from `StorageInputSlot::TransactionRequestSlot`).
//!   - `StorageCheckpointForm` (`ALL` of `30` variants, wire codes `1_u8..=30_u8`):
//!     - Variants: `CreateCheckpoint { store_root, schema_version }`, `VerifyCheckpoint { store_root, schema_version }`, `PrepareMigration { store_root, source_version, target_version }`, `CommitMigration { store_root, source_version, target_version }`, and `RollbackCheckpoint { store_root, target_version }`.
//!     - Projections: `store_root`, `operation_kind`, `source_or_active_version`, `target_version`, `mutates_state`, `requires_single_use_ticket`, and `const fn single_use_ticket_form(self) -> Option<SingleUseFormDescriptor>` (returning `Some(SingleUseFormDescriptor::PublicUnscoped { material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce, declared_byte_length: SINGLE_USE_CHECKPOINT_TICKET_ENCODED_BYTES })` on `PrepareMigration` and `CommitMigration`, and `None` otherwise).
//!   - `StorageCheckpointResultForm` (`ALL` of `30` variants, wire codes `1_u8..=30_u8`):
//!     - Variants: `CheckpointSnapshotReceipt { store_root, schema_version }`, `CheckpointVerifiedReceipt { store_root, schema_version }`, `MigrationPreparedReceipt { store_root, source_version, target_version }`, `MigrationCommittedReceipt { store_root, source_version, target_version }`, and `CheckpointRolledBackReceipt { store_root, target_version }`.
//!     - Projections: `const fn from_request_form(request_form: StorageCheckpointForm) -> Self`, `store_root`, `operation_kind`, `source_or_active_version`, `target_version`, and `const fn inherited_input_fields(self) -> &'static [StorageFormInheritanceRule]` (inheriting `StoreRoot`, `CheckpointOperation`, `SourceSchemaVersion`, and `TargetSchemaVersion` from `CheckpointRequestSlot` plus `MigrationTicketSlot` on migration variants).
//! - Typed table keys, data-only record views, and owned boundary product wrappers (each `Clone` wrapper keeping its closed form descriptor and `StorageEncodingVersion::V1`-prefixed private `canonical_bytes: Vec<u8>` private, constructed exclusively via `try_new`, validated exclusively via `decode_receipt`, and fingerprinted via `keyed_digest(&self, params: StorageProductKeyedDigestParams<'_>) -> StorageProductKeyedDigestReturn` over `StorageProductKeyedDigestParams<'a> { pub secret: &'a SecretWrapper, pub digest_key: &'a [u8], pub context: &'a [u8] }` delegating to `SecretWrapper::keyed_digest` from [`boundary_wrappers::secret_wrapper`]):
//!   - Table key and data-only record views (`Clone`, `Debug`, `PartialEq`, `Eq`, `Hash`):
//!     - `StorageTableKeyView`: `CiphertextRoot(MerkleRoot)` (for `CiphertextIndex`, matching `scheme_id`), `CasAssetRoot(MerkleRoot)` (for `CasIndex`, enforcing `CommitmentSchemeId::CtMerkle512_4kV1`), `Entitlement(EntitlementId)` (for `Entitlements`, validated via `EntitlementId::decode_receipt` under `entitlement_id_form`), and `Bytes64Key([u8; STORAGE_BYTES64_WIDTH])` (non-zero `64`-byte canonical key for `Jobs`, `Resolutions`, `Requests`, `Independence`, `StateViews`, `Settings`, `Health`, and `ConsentTrace`), exposing `canonical_sort_bytes(&self) -> StorageCanonicalKeyBytesReturn` (`Result<Vec<u8>, StorageDeclarationError>`).
//!     - `HeldSidecarBindingView { pub parameter_set_digest: ParameterSetDigest, pub sidecar_root: MerkleRoot }` and `CiphertextHoldingRecordView { pub holding_kind: StorageHoldingKind, pub ciphertext_byte_length: u64, pub deployment_id: Option<DeploymentId>, pub locators: Vec<SwarmLocatorProduct>, pub held_sidecars: Vec<HeldSidecarBindingView> }` (`SW-05@v2`: sharing one `MerkleRoot`-keyed ciphertext copy across `1..=MAX_LOCATORS_PER_CIPHERTEXT` distinct multi-homed `SwarmLocatorProduct`s from [`protocol_products::swarm_locators`] with `holding_kind` carried as `StorageHoldingKind`).
//!     - `CasIndexRecordView { pub tarball_byte_length: u64, pub integrity_digest: [u8; STORAGE_BYTES64_WIDTH], pub resolving_project_count: u32, pub pinned_by_live_project: bool, pub last_used_unix_millis: u64 }` and `EntitlementStorageRecordView { pub asset_root: MerkleRoot, pub parameter_set_digest: ParameterSetDigest, pub interval_index: IntervalIndex, pub envelope_digest: [u8; STORAGE_BYTES64_WIDTH], pub custody_envelope_slot_digest: [u8; STORAGE_BYTES64_WIDTH] }` (storing only opaque `custody-port` slot digests, never decrypted credentials or raw secrets).
//!     - `PrincipalScopedMetadataRecordView { pub record_schema_version: StorageSchemaVersion, pub acting_principal: Option<PrincipalId>, pub recorded_at_unix_millis: u64, pub canonical_data_bytes: Vec<u8> }` and `TransactionalMetadataRecordView { pub record_schema_version: StorageSchemaVersion, pub settlement_tier: Option<SettlementTierIdentifier>, pub stage_idempotency_key: Option<StageIdempotencyKey>, pub updated_at_unix_millis: u64, pub canonical_data_bytes: Vec<u8> }` (wrapped inside closed `StorageTableRecordView`).
//!     - `StorageTableOperationView` (`GetByKey { key: StorageTableKeyView }`, `RangeScan { start_key_inclusive: StorageTableKeyView, end_key_inclusive: StorageTableKeyView, max_records: u16 }`, `UpsertRecord { key: StorageTableKeyView, record: StorageTableRecordView }`, `CompareAndSwapRecord { key: StorageTableKeyView, expected_existing: Option<StorageTableRecordView>, replacement: StorageTableRecordView }`, `DeleteByKey { key: StorageTableKeyView }`; exposing `operation_kind`).
//!     - `StorageKeyedRecordEntryView { pub key: StorageTableKeyView, pub record: StorageTableRecordView }` and `StorageTransactionFencingView` (`ReadOnly`, `StageIdempotent { idempotency_key: StageIdempotencyKey, input_fingerprint: InputFingerprint }`, `LeaseFenced { idempotency_key: StageIdempotencyKey, fencing_token: FencingToken, input_fingerprint: InputFingerprint }` over [`boundary_wrappers::idempotency_primitives`]).
//!   - `StorageTransactionRequestProduct` (`StorageTransactionRequestView { pub fencing: StorageTransactionFencingView, pub operations: Vec<StorageTableOperationView> }`, `StorageTransactionRequestConstructorParams`, `DecodeStorageTransactionRequestParams`, `StorageTransactionRequestTryNewReturn`, `DecodeStorageTransactionRequestReturn` returning `DecodeStorageTransactionRequestSuccessReturn { pub view: StorageTransactionRequestView }`).
//!   - `StorageTransactionResponseProduct` (`StorageTransactionResponseView::SnapshotRecords { records: Vec<StorageKeyedRecordEntryView> }` or `StorageTransactionResponseView::CommittedWrite { applied_operation_count: u16, committed_at_unix_millis: u64, authoritative_fencing_token: Option<FencingToken>, retained_holding_kind: Option<StorageHoldingKind> }`, `StorageTransactionResponseConstructorParams`, `DecodeStorageTransactionResponseParams { pub accepted_form: StorageTransactionResultForm, pub expected_request_form: Option<StorageTransactionForm> }`, `StorageTransactionResponseTryNewReturn`, `DecodeStorageTransactionResponseReturn` returning `DecodeStorageTransactionResponseSuccessReturn { pub view: StorageTransactionResponseView }`).
//!   - Move-only (`!Clone`, `!Copy`, `Send + Sync + 'static`, never shared via `Arc`/`Rc`) `SingleUseStorageCheckpointTicket` wrapping `SingleUseWrapper` from [`boundary_wrappers::single_use_wrapper`] (`SingleUseCheckpointTicketView { pub presence_nonce: [u8; STORAGE_PRESENCE_NONCE_BYTES], pub migration_target_commitment: [u8; STORAGE_BYTES64_WIDTH], pub issued_at_unix_millis: u64 }`, `SingleUseStorageCheckpointTicketConstructorParams`, `DecodeSingleUseStorageCheckpointTicketParams`, `SingleUseStorageCheckpointTicketTryNewReturn`, `DecodeSingleUseStorageCheckpointTicketReturn`):
//!     - Operations: `checkpoint_form`, `single_use_form_descriptor`, borrow-only `decode_receipt`, borrow-only `keyed_digest`, descriptor-only `Debug`/`Display`, `#[cfg(any(test, feature = "test-support"))]` `subtle::ConstantTimeEq`/`PartialEq`/`Eq`, and consuming `commit(self, params: SingleUseCommitParams) -> SingleUseStorageCheckpointTicketCommitReturn` (`Result<SingleUseStorageCheckpointTicketCommitOutcome, SingleUseStorageCheckpointTicketCommitError>`).
//!     - Commit outcome and recovery error: `SingleUseStorageCheckpointTicketCommitOutcome` pairs `commit_receipt: SingleUseCommitReceipt` with `checkpoint_form: StorageCheckpointForm` and `ticket_view: SingleUseCheckpointTicketView`; move-only `SingleUseStorageCheckpointTicketCommitError` exposes `reason(&self) -> &StorageDeclarationError`, `into_unconsumed(self) -> SingleUseStorageCheckpointTicket`, descriptor-only `Debug`/`Display`, `Error::source`, and `#[cfg(any(test, feature = "test-support"))]` `PartialEq`/`Eq`.
//!   - `StorageCheckpointRequestProduct` (`StorageCheckpointRequestView { pub idempotency_key: StageIdempotencyKey, pub fencing_token: Option<FencingToken>, pub input_fingerprint: InputFingerprint, pub checkpoint_id_bytes64: [u8; STORAGE_BYTES64_WIDTH], pub requested_at_unix_millis: u64, pub table_schemas: BTreeSet<StorageTableSchemaForm> }`, `StorageCheckpointRequestConstructorParams`, `DecodeStorageCheckpointRequestParams`, `StorageCheckpointRequestTryNewReturn`, `DecodeStorageCheckpointRequestReturn` returning `DecodeStorageCheckpointRequestSuccessReturn { pub view: StorageCheckpointRequestView }`):
//!     - Move-only stage invocation bundle: `StorageCheckpointInvocationInputs { pub request: StorageCheckpointRequestProduct, pub migration_ticket: Option<SingleUseStorageCheckpointTicket> }` (`!Clone`, `!Copy`, `Send + Sync + 'static`, descriptor-only `Debug`, `#[cfg(any(test, feature = "test-support"))]` `PartialEq`/`Eq`) exposing borrow-only `validate_for_form(&self, accepted_form: StorageCheckpointForm) -> ValidateCheckpointInvocationReturn` (`Result<ValidatedCheckpointInvocationView, StorageDeclarationError>`).
//!   - `StorageCheckpointResponseProduct` (`StorageCheckpointResponseView { pub checkpoint_id_bytes64: [u8; STORAGE_BYTES64_WIDTH], pub completed_at_unix_millis: u64, pub authoritative_fencing_token: Option<FencingToken>, pub verified_table_count: u16, pub state_digest_bytes64: [u8; STORAGE_BYTES64_WIDTH] }`, `StorageCheckpointResponseConstructorParams`, `DecodeStorageCheckpointResponseParams { pub accepted_form: StorageCheckpointResultForm, pub expected_request_form: Option<StorageCheckpointForm> }`, `StorageCheckpointResponseTryNewReturn`, `DecodeStorageCheckpointResponseReturn` returning `DecodeStorageCheckpointResponseSuccessReturn { pub view: StorageCheckpointResponseView }`).
//! - Static member declaration `StorageDeclaration` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`) and stage plan parameters `StoragePlanParams` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, wrapping `StorageStageOperationPlan` which also derives `Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`):
//!   - `StorageDeclaration` scope and accepted forms: keeps private `member_id: StorageIdentifier`, holder-scoped non-empty `scoped_store_roots: BTreeSet<StorageRootIdentifier>` (`1..=6` roots), `accepted_table_schemas: BTreeSet<StorageTableSchemaForm>` (`1..=17` schemas within `scoped_store_roots` and `[min_retained_schema_version..=max_supported_schema_version]`), `accepted_transaction_forms: BTreeSet<StorageTransactionForm>` (`1..=51` forms within `accepted_table_schemas`), and `accepted_checkpoint_forms: BTreeSet<StorageCheckpointForm>` (`1..=30` forms within `scoped_store_roots` and retained versions).
//!   - `StorageDeclaration` retention, finality, and construction: keeps private `min_retained_schema_version: StorageSchemaVersion`, `max_supported_schema_version: StorageSchemaVersion`, `max_operations_per_transaction: u16` (`1..=MAX_TRANSACTION_OPERATIONS_U16`), non-empty `cross_slot_relations: BTreeSet<StorageCrossSlotRelation>` (`1..=5` relations), `inner_backing: StorageInnerBackingKind`, `performs_irreversible_effect: bool`, `finality_mode: Option<StorageFinalityMode>`, `crash_repetition: StorageCrashRepetitionBehavior`, `can_raise_post_admission_refusal: bool`, and `refusal_can_follow_own_effect: bool`.
//!     Constructed exclusively via `StorageDeclaration::try_new(params: StorageDeclarationConstructorParams) -> StorageDeclarationTryNewReturn` (`Result<StorageDeclaration, StorageDeclarationError>`) with read-only accessors.
//!   - `StorageStageOperationPlan` (`Transaction { expected_table_schema: StorageTableSchemaForm, required_mode: StorageTransactionMode, requires_fencing_token: bool, max_batch_operations: u16 }` or `Checkpoint { target_store_root: StorageRootIdentifier, operation_kind: StorageCheckpointOperationKind, source_or_active_version: StorageSchemaVersion, target_version: StorageSchemaVersion }`) wrapped inside `StoragePlanParams` with private `operation_plan` constructed exclusively via `StoragePlanParams::try_new(params: StoragePlanParamsConstructorParams) -> StoragePlanParamsTryNewReturn` (`Result<StoragePlanParams, StorageDeclarationError>`), exposing `operation_plan(&self) -> StorageStageOperationPlan`.
//! - Uniquely owned thread-safe error `StorageDeclarationError` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, holding zero `Arc`/`Rc` handles and zero raw secret bytes):
//!   - Callee-error and versioned-encoding variants: `SecretWrapper(SecretWrapperError)`, `SingleUseWrapper(SingleUseWrapperError)`, `IdempotencyPrimitive(IdempotencyPrimitiveError)`, `DeploymentIdentity(DeploymentIdentityError)`, `MerkleCommitment(MerkleCommitmentError)`, `SwarmLocators(SwarmLocatorsError)` (each surfaced unchanged via `std::error::Error::source`), `EmptyCanonicalEncoding`, `UnsupportedEncodingVersion { wire_code: u8 }`, `EncodedPayloadExceedsMaximum { actual_bytes: usize, max_bytes: usize }`, `MalformedCanonicalFrame`, and `NonCanonicalReencoding`.
//!   - Identifier and digest-transcript variants: `UnknownIdentifierName { domain: StorageDeclarationDomain, unrecognized_name: String }`, `UnknownWireCode { domain: StorageDeclarationDomain, wire_code: u8 }`, `DigestContextExceedsMaximum { actual_bytes: usize, max_bytes: usize }`, and `DigestTranscriptLengthOverflow { context_bytes: usize, encoding_bytes: usize }`.
//!   - Transaction and table-record variants: `FormDescriptorMismatch`, `OutputFormInheritanceMismatch`, `FencingModeMismatch`, `MutationInReadOnlySnapshot`, `EmptyTransactionOperations`, `TransactionOperationsExceedMaximum { actual_count: usize, max_count: usize }`, `InvalidRangeScanBounds`, `KeyDoesNotMatchTableSchema`, `RecordDoesNotMatchTableSchema`, `AllZeroBytes64Value`, `ZeroUnixMillisTimestamp`, `ObjectByteLengthExceedsMaximum { actual_bytes: u64, max_bytes: u64 }`, and `RecordPayloadLengthOutOfBounds { actual_bytes: usize, max_bytes: usize }`.
//!   - `SW-05@v2` index, snapshot, single-use ticket, checkpoint, and declaration variants: `CasIndexRequiresCtMerkle512 { actual_scheme_id: CommitmentSchemeId }`, `InvalidCiphertextLocatorCount { actual_count: usize, max_count: usize }`, `DuplicateOrMismatchedCiphertextLocator`, `HeldSidecarsExceedMaximum { actual_count: usize, max_count: usize }`, `DuplicateOrMismatchedSidecarBinding`, `NonAscendingSnapshotRecordKeys`, `SnapshotRecordCountExceedsMaximum { actual_count: usize, max_count: usize }`, `InvalidCommittedWriteReceipt`, `CheckpointFormDisallowsSingleUseTicket`, `MissingRequiredMigrationTicket`, `UnexpectedMigrationTicket`, `AllZeroPresenceNonce`, `InvalidCheckpointTableSchemaList`, `InvalidCheckpointResponseReceipt`, and `InvalidStorageDeclaration`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Standard `<Type>Overrides` and `build_<type>` builders for every owned struct, view, constructor/decode parameter struct (`StorageProductKeyedDigestParams` taking handed borrows `secret`, `digest_key`, and `context` ahead of `StorageProductKeyedDigestParamsOverrides`), `StorageCheckpointInvocationInputs`, `StorageDeclaration`, `StoragePlanParams`, and all five boundary product wrappers (`build_storage_transaction_request_product`, `build_storage_transaction_response_product`, `build_single_use_storage_checkpoint_ticket`, `build_storage_checkpoint_request_product`, `build_storage_checkpoint_response_product`).
//!   - Multi-sample deterministic seeded `proptest` form builders and sample-batch emitters (`StorageFormSampleParams`, `arb_storage_transaction_request_for_form`, `arb_storage_transaction_request`, `build_storage_transaction_request_form_samples`, `arb_storage_transaction_response_for_form`, `arb_storage_transaction_response`, `build_storage_transaction_response_form_samples`, `arb_single_use_storage_checkpoint_ticket_for_form`, `arb_single_use_storage_checkpoint_ticket`):
//!     Also exports `arb_storage_checkpoint_request_for_form`, `arb_storage_checkpoint_request`, `build_storage_checkpoint_request_form_samples`, `arb_storage_checkpoint_response_for_form`, `arb_storage_checkpoint_response`, and `build_storage_checkpoint_response_form_samples`, covering all `51` `StorageTransactionForm::ALL`, `51` `StorageTransactionResultForm::ALL`, `12` ticket-bearing `StorageCheckpointForm`, `30` `StorageCheckpointForm::ALL`, and `30` `StorageCheckpointResultForm::ALL` variants across declared bounds and seeded interior ranges.
//!   - Shrinking malformed-encoding `proptest` generators (`arb_malformed_storage_transaction_request_for_form`, `arb_malformed_storage_transaction_request`, `arb_malformed_storage_transaction_response_for_form`, `arb_malformed_storage_transaction_response`, `arb_malformed_single_use_storage_checkpoint_ticket_for_form`, `arb_malformed_single_use_storage_checkpoint_ticket`, `arb_malformed_storage_checkpoint_request_for_form`, `arb_malformed_storage_checkpoint_request`, `arb_malformed_storage_checkpoint_response_for_form`, `arb_malformed_storage_checkpoint_response`):
//!     Composes empty encodings, unsupported `StorageEncodingVersion` wire codes (`0_u8`, `2_u8..=u8::MAX`), `SingleUseFormDescriptor` mismatches, truncated/trailing/over-ceiling byte frames, unknown wire codes, mismatched-form header-wire-code arms keeping `raw[1] != form.wire_code()`, and non-canonical re-encodings wrapped under valid descriptors.
//!     Every header-patched or body-mutated arm stamping `[StorageEncodingVersion::V1.wire_code(), form.wire_code()]` onto `raw[0..2]` constructs `raw[2..]` strictly from an incompatible fencing mode (`(other_form.mode(), other_form.requires_fencing_token()) != (form.mode(), form.requires_fencing_token())` on `StorageTransactionForm`) or a disjoint `StorageTableKeyView` / `StorageTableRecordView` / domain-invariant violation (mutations in `ReadSnapshot`, non-`CtMerkle512_4kV1` `CasIndex` keys, duplicate or mismatched locators/sidecars/keys, zero digests/timestamps).
//!     Never stamps `form.wire_code()` onto an arbitrary `other_form != form` body because sibling `SW-05@v2` `ReadSnapshot` `CiphertextIndex` variants `StorageTransactionForm::ALL[0]` and `ALL[1]` differing only in `SwarmLocatorKind` encode zero `SwarmLocatorProduct` bytes in `GetByKey` and `RangeScan` over `StorageTableKeyView::CiphertextRoot` and would otherwise yield valid frames for `form`.
//!   - Reusable four-slot product-form conformance runner `run_storage_declaration_form_conformance(deps: &StorageFormConformanceDeps, params: StorageFormConformanceParams, payload: StorageFormConformancePayload) -> StorageFormConformanceReturn` (`StorageFormConformanceFn`, `mock_run_storage_declaration_form_conformance`):
//!     Replays persisted `StorageFormConformanceRegressionCase` fixtures (including `MalformedRejected` regression fixtures covering `StorageTransactionForm::ALL[0]` / `ALL[1]` and seed `5890546410361081527`, carrying closed `StorageFormConformanceSubject` reconstructing `!Clone` `SingleUseStorageCheckpointTicket` samples per pass) and `FileFailurePersistence::SourceParallel("proptest-regressions")` ahead of seeded samples across closed `StorageFormConformanceCheck` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, `ALL`, `name`: `ValidRoundTrip`, `DeterministicReencode`, `EmptyEncodingRefused`, `UnsupportedVersionRefused`, `MalformedRejected`), with `StorageFormConformanceSuccessReturn`, `StorageFormConformanceError`, and `<Type>Overrides` plus `build_<type>` builders.
//! - Coverage-guided fuzz target `fuzz/fuzz_targets/declaration.rs` in `packages/storage-port/fuzz` (`XA-03@v2`, `SW-05@v2`):
//!   Exercises only the public and `test-support` surface across all five receipt decoders (`StorageTransactionRequestProduct::decode_receipt`, `StorageTransactionResponseProduct::decode_receipt`, `SingleUseStorageCheckpointTicket::decode_receipt`, `StorageCheckpointRequestProduct::decode_receipt`, `StorageCheckpointResponseProduct::decode_receipt`), `StorageCheckpointInvocationInputs::validate_for_form`, `StorageDeclaration::try_new`, `StoragePlanParams::try_new`, and all closed identifier/form `try_from_name` and `try_from_wire_code` admissions, seeded from `arb_malformed_*` with reduced failing inputs persisted as `StorageFormConformanceRegressionCase` fixtures replayed by the unit tests.
//!
//! Branches (`name`, `try_from_name`, `TryFrom<&str>`, `wire_code`, `try_from_wire_code`, and `TryFrom<u8>` across all owned closed identifier enums):
//! - `BRANCH-IDENTIFIER-SPELLING`: Condition: any closed variant of an owned identifier enum (`StorageDeclarationDomain`, `StorageIdentifier`, `StorageEncodingVersion`, `StorageSchemaVersion`, `StorageRootIdentifier`, `StorageBudgetDomain`, `StorageHoldingKind`, `StorageTableId`, `StorageTransactionMode`, `StorageIsolationLevel`, `StorageRecordOperationKind`, `StorageCheckpointOperationKind`, `StorageInputSlot`, `StorageInheritedProperty`, `StorageFinalityMode`, `StorageCrashRepetitionBehavior`, `StorageInnerBackingKind`, `StorageCrossSlotRelation`, or `StorageProductKind`) is queried via `name(self)`.
//!   Decision: exhaustive `match` maps each closed variant to its distinct canonical lowercase snake-case `&'static str` spelling. Dependency: none. Outcome: returns the variant's distinct static spelling.
//! - `BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME`: Condition: boundary `name` matches a spelling in the target identifier's `ALL` slice. Decision: total spelling comparison across `ALL` locates the unique variant owning `name`. Dependency: `<Identifier>::name`. Outcome: returns `Ok(variant)`.
//! - `BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME`: Condition: boundary `name` matches no spelling in the target identifier's `ALL` slice. Decision: spelling scan exhausts `ALL` without match and fails closed at the boundary. Dependency: `<Identifier>::name`. Outcome: returns `Err(StorageDeclarationError::UnknownIdentifierName { domain, unrecognized_name: name.to_owned() })`.
//! - `BRANCH-IDENTIFIER-WIRE-CODE`: Condition: any closed variant of an owned identifier enum is queried via `wire_code(self)`. Decision: exhaustive `match` maps each variant to its distinct nonzero `u8` wire code (`0_u8` reserved). Dependency: none. Outcome: returns the variant's nonzero `u8` wire code.
//! - `BRANCH-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE`: Condition: boundary `wire_code` matches a variant in the target identifier's `ALL` slice. Decision: total wire-code comparison across `ALL` selects the unique owning variant. Dependency: `<Identifier>::wire_code`. Outcome: returns `Ok(variant)`.
//! - `BRANCH-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE`: Condition: boundary `wire_code` matches no variant in `ALL` (including `0_u8` and out-of-range codes). Decision: wire-code check refuses unrecognized byte fail-closed. Dependency: `<Identifier>::wire_code`. Outcome: returns `Err(StorageDeclarationError::UnknownWireCode { domain, wire_code })`.
//!
//! Branches (`StorageSchemaVersion::is_within_retained_range`, `StorageHoldingKind::is_evictable`, `StorageHoldingKind::merge_retention`, `StorageTableId::budget_domain`, `StorageTableId::store_root`, `StorageTransactionMode::mutates_state`, `StorageRecordOperationKind::is_mutation`, `StorageCheckpointOperationKind::mutates_state`, and `StorageCheckpointOperationKind::requires_single_use_ticket`):
//! - `BRANCH-SCHEMA-VERSION-WITHIN-RETAINED-RANGE`: Condition: `min_retained.wire_code() <= self.wire_code() && self.wire_code() <= max_supported.wire_code()`. Decision: compares ordered `StorageSchemaVersion` wire codes without text conversion. Dependency: `StorageSchemaVersion::wire_code`. Outcome: returns `true`.
//! - `BRANCH-SCHEMA-VERSION-OUTSIDE-RETAINED-RANGE`: Condition: `self.wire_code() < min_retained.wire_code() || self.wire_code() > max_supported.wire_code()`. Decision: detects unretained, inverted, or unsupported table-schema version range. Dependency: `StorageSchemaVersion::wire_code`. Outcome: returns `false`.
//! - `BRANCH-HOLDING-KIND-OBLIGATED-NON-EVICTABLE`: Condition: `self == StorageHoldingKind::Obligated`. Decision: exhaustive `match` marks obligated ciphertext holdings non-evictable (`SW-05@v2`). Dependency: none. Outcome: returns `false`.
//! - `BRANCH-HOLDING-KIND-VOLUNTARY-EVICTABLE`: Condition: `self == StorageHoldingKind::Voluntary`. Decision: exhaustive `match` marks voluntary ciphertext holdings eligible for quota eviction (`SW-05@v2`). Dependency: none. Outcome: returns `true`.
//! - `BRANCH-HOLDING-KIND-MERGE-RETENTION-OBLIGATED`: Condition: `self == StorageHoldingKind::Obligated || other == StorageHoldingKind::Obligated`. Decision: exhaustive `match` over `(self, other)` preserves non-evictable `Obligated` status across multi-homed transport registrations (`SW-05@v2`). Dependency: none. Outcome: returns `StorageHoldingKind::Obligated`.
//! - `BRANCH-HOLDING-KIND-MERGE-RETENTION-VOLUNTARY`: Condition: `self == StorageHoldingKind::Voluntary && other == StorageHoldingKind::Voluntary`. Decision: exhaustive `match` over `(self, other)` retains `Voluntary` when neither registration carries an obligation. Dependency: none. Outcome: returns `StorageHoldingKind::Voluntary`.
//! - `BRANCH-TABLE-AND-OPERATION-CLASSIFICATION-PROJECTIONS`: Condition: `StorageTableId`, `StorageTransactionMode`, `StorageRecordOperationKind`, `StorageTableOperationView`, or `StorageCheckpointOperationKind` is queried for `budget_domain`, `store_root`, `mutates_state`, `is_mutation`, `operation_kind`, or `requires_single_use_ticket`.
//!   Decision: exhaustive `match` projects `CiphertextIndex` onto `(CiphertextStore, OwnedCiphertext)`, `CasIndex` onto `(PlaintextCas, PlaintextCas)`, remaining tables onto `TransactionalMetadata` and their owning `StorageRootIdentifier`, read vs write operations onto boolean mutation flags, and `PrepareSchemaMigration`/`CommitSchemaMigration` onto `requires_single_use_ticket == true`. Dependency: none. Outcome: returns the closed typed identifier or `bool`.
//!
//! Branches (`StorageTableSchemaForm`, `StorageTransactionForm`, `StorageTransactionResultForm`, `StorageCheckpointForm`, `StorageCheckpointResultForm`, and `StorageTableKeyView::canonical_sort_bytes`):
//! - `BRANCH-FORM-DESCRIPTOR-SPELLING-WIRE-CODE-AND-PROJECTIONS`: Condition: any closed variant in `StorageTableSchemaForm::ALL`, `StorageTransactionForm::ALL`, `StorageTransactionResultForm::ALL`, `StorageCheckpointForm::ALL`, or `StorageCheckpointResultForm::ALL` is queried for `name`, `wire_code`, `table_id`, `schema_version`, `budget_domain`, `store_root`, `commitment_scheme_id`, `locator_kind`, `principal_id_form`, `entitlement_id_form`, `table_schema`, `mode`, `isolation_level`, `requires_fencing_token`, `is_fenced`, `operation_kind`, `source_or_active_version`, `target_version`, `mutates_state`, `requires_single_use_ticket`, or `single_use_ticket_form`.
//!   Decision: exhaustive `match` returns the variant's distinct static spelling, distinct nonzero `u8` wire code, projected closed identifiers, or `Option<SingleUseFormDescriptor>` (`PublicSingleUseMaterialKind::PresenceConfirmationNonce` of width `SINGLE_USE_CHECKPOINT_TICKET_ENCODED_BYTES` on migration checkpoint forms).
//!   Dependency: `StorageTableId::budget_domain`, `StorageTableId::store_root`.
//!   Outcome: returns the exact projected closed descriptor metadata value.
//! - `BRANCH-FORM-DESCRIPTOR-ADMIT-KNOWN`: Condition: boundary `name` or `wire_code` matches a variant in the target form descriptor's `ALL` slice.
//!   Decision: total spelling or wire-code match across `ALL` selects the unique form descriptor variant.
//!   Dependency: `<Form>::name` or `<Form>::wire_code`.
//!   Outcome: returns `Ok(form_descriptor)`.
//! - `BRANCH-FORM-DESCRIPTOR-REFUSE-UNKNOWN`: Condition: boundary `name` or `wire_code` matches no variant in the target form descriptor's `ALL` slice.
//!   Decision: boundary admission fails closed on unrecognized form spelling or wire code (`0_u8` or out-of-range).
//!   Dependency: `<Form>::name` or `<Form>::wire_code`.
//!   Outcome: returns `Err(StorageDeclarationError::UnknownIdentifierName { domain, unrecognized_name })` or `Err(StorageDeclarationError::UnknownWireCode { domain, wire_code })`.
//! - `BRANCH-OUTPUT-FORM-COMPUTATION-AND-INHERITANCE`: Condition: `StorageTransactionResultForm::from_request_form` or `StorageCheckpointResultForm::from_request_form` computes the output form from an input form, or `inherited_input_fields` is queried on an output form.
//!   Decision: exhaustive `match` maps `ReadSnapshot` to `SnapshotRecords`, `AtomicWrite` to `CommittedWriteReceipt { fenced: false }`, `LeaseFencedAtomicWrite` to `CommittedWriteReceipt { fenced: true }`, and each `StorageCheckpointForm` variant to its matching `StorageCheckpointResultForm` variant, returning the static `StorageFormInheritanceRule` slice naming the source `StorageInputSlot` for every inherited property.
//!   Dependency: none.
//!   Outcome: returns the computed output form descriptor or `&'static [StorageFormInheritanceRule]`.
//! - `BRANCH-KEY-CANONICAL-SORT-BYTES-REFUSAL`: Condition: `self` is `StorageTableKeyView::Bytes64Key([0_u8; STORAGE_BYTES64_WIDTH])`, `CasAssetRoot(root)` with `root.scheme_id() != CommitmentSchemeId::CtMerkle512_4kV1`, or `Entitlement(entitlement_id)` failing `EntitlementId::decode_receipt` under `entitlement_id.form_descriptor()`.
//!   Decision: refuses all-zero `64`-byte keys, non-`CtMerkle512_4kV1` CAS asset keys (`SW-05@v2`), or corrupt `EntitlementId` wrappers before producing canonical sort bytes.
//!   Dependency: `MerkleRoot::scheme_id` from [`protocol_products::merkle_commitment`], `EntitlementId::decode_receipt` from [`protocol_products::deployment_identity`].
//!   Outcome: returns `Err(StorageDeclarationError::AllZeroBytes64Value)`, `Err(StorageDeclarationError::CasIndexRequiresCtMerkle512 { actual_scheme_id })`, or `Err(StorageDeclarationError::DeploymentIdentity(error))`.
//! - `BRANCH-KEY-CANONICAL-SORT-BYTES-VALID`: Condition: `self` holds a valid non-zero `CiphertextRoot`, `CtMerkle512_4kV1` `CasAssetRoot`, receipt-validated `EntitlementId`, or non-zero `Bytes64Key`.
//!   Decision: extracts the canonical big-endian key byte slice (`64` bytes for roots and `Bytes64Key`; `32` or `64` bytes from `EntitlementIdView`) for total lexicographic range-scan and snapshot-ordering comparisons.
//!   Dependency: `MerkleRoot::to_bytes` from [`protocol_products::merkle_commitment`], `EntitlementId::decode_receipt` from [`protocol_products::deployment_identity`].
//!   Outcome: returns `Ok(Vec<u8>)`.
//!
//! Branches (`StorageDeclaration::try_new` and `StoragePlanParams::try_new`):
//! - `BRANCH-DECLARATION-TRY-NEW-INVALID-ROOTS-OR-VERSION-RANGE`: Condition: `params.scoped_store_roots` is empty or `!params.min_retained_schema_version.is_within_retained_range(params.min_retained_schema_version, params.max_supported_schema_version)`.
//!   Decision: refuses unscoped empty store-root sets or inverted schema retention bounds.
//!   Dependency: `StorageSchemaVersion::is_within_retained_range`.
//!   Outcome: returns `Err(StorageDeclarationError::InvalidStorageDeclaration)`.
//! - `BRANCH-DECLARATION-TRY-NEW-UNSCOPED-FORMS`: Condition: `accepted_table_schemas`, `accepted_transaction_forms`, or `accepted_checkpoint_forms` is empty, references a `StorageRootIdentifier` outside `scoped_store_roots` or a `StorageTableSchemaForm` outside `accepted_table_schemas`, or carries a `StorageSchemaVersion` outside `[min_retained_schema_version..=max_supported_schema_version]`.
//!   Decision: enforces holder-scoped least-authority root containment, table-schema closure, and schema retention bounds across all declared `BTreeSet` form sets.
//!   Dependency: `StorageTableSchemaForm::store_root`, `StorageTableSchemaForm::schema_version`, `StorageTransactionForm::table_schema`, `StorageCheckpointForm::store_root`, `StorageSchemaVersion::is_within_retained_range`.
//!   Outcome: returns `Err(StorageDeclarationError::InvalidStorageDeclaration)`.
//! - `BRANCH-DECLARATION-TRY-NEW-INVALID-BATCH-RELATIONS-OR-FINALITY`: Condition: `max_operations_per_transaction` lies outside `1..=MAX_TRANSACTION_OPERATIONS_U16`, `cross_slot_relations` is empty, `performs_irreversible_effect != finality_mode.is_some()`, `crash_repetition == ReadOnlyIdempotent` while `performs_irreversible_effect` is `true` or any accepted transaction/checkpoint form mutates state, or `refusal_can_follow_own_effect` is `true` without `(performs_irreversible_effect && can_raise_post_admission_refusal && finality_mode == Some(StorageFinalityMode::Compensable))`.
//!   Decision: refuses illegal batch limits, empty relation sets, or irreversible finality/crash-repetition combinations.
//!   Dependency: `StorageTransactionForm::mode`, `StorageCheckpointForm::mutates_state`.
//!   Outcome: returns `Err(StorageDeclarationError::InvalidStorageDeclaration)`.
//! - `BRANCH-DECLARATION-TRY-NEW-VALID`: Condition: all store-root scopes, retained schema versions, non-empty `BTreeSet` table/transaction/checkpoint form sets, batch bounds, cross-slot relations, and finality invariants hold.
//!   Decision: constructs immutable `StorageDeclaration` exposing read-only getters for every declared field.
//!   Dependency: none.
//!   Outcome: returns `Ok(StorageDeclaration)`.
//! - `BRANCH-PLAN-PARAMS-TRY-NEW-INVALID`: Condition: `params.operation_plan` is `Transaction { max_batch_operations, required_mode, requires_fencing_token, .. }` with `max_batch_operations` outside `1..=MAX_TRANSACTION_OPERATIONS_U16` or `(required_mode == ReadOnlySnapshot && requires_fencing_token)`, or `Checkpoint { operation_kind, source_or_active_version, target_version, .. }` where non-migration operations carry `source_or_active_version != target_version` or migration operations carry `target_version.wire_code() < source_or_active_version.wire_code()`.
//!   Decision: refuses contradictory stage plan parameters before fold or receipt evaluation.
//!   Dependency: `StorageSchemaVersion::wire_code`.
//!   Outcome: returns `Err(StorageDeclarationError::InvalidStorageDeclaration)`.
//! - `BRANCH-PLAN-PARAMS-TRY-NEW-VALID`: Condition: `params.operation_plan` satisfies transaction batch/fencing or checkpoint version-progression invariants.
//!   Decision: constructs `StoragePlanParams` exposing `operation_plan(&self)`.
//!   Dependency: none.
//!   Outcome: returns `Ok(StoragePlanParams)`.
//!
//! Branches (`StorageTransactionRequestProduct::try_new`, `form`, and `decode_receipt`):
//! - `BRANCH-TX-REQUEST-ENCODE-FENCING-OR-BATCH-REFUSAL`: Condition: `params.view.fencing` disagrees with `params.form` (`ReadSnapshot` requiring `ReadOnly`, `AtomicWrite` requiring `StageIdempotent`, `LeaseFencedAtomicWrite` requiring `LeaseFenced`), or `params.view.operations` is empty or exceeds `MAX_TRANSACTION_OPERATIONS`.
//!   Decision: rejects mismatched fencing mode or out-of-bounds batch operation count ahead of byte serialization.
//!   Dependency: `StorageTransactionForm::mode`, `StorageTransactionForm::requires_fencing_token`.
//!   Outcome: returns `Err(StorageDeclarationError::FencingModeMismatch)`, `Err(StorageDeclarationError::EmptyTransactionOperations)`, or `Err(StorageDeclarationError::TransactionOperationsExceedMaximum { actual_count, max_count: MAX_TRANSACTION_OPERATIONS })`.
//! - `BRANCH-TX-REQUEST-ENCODE-READ-ONLY-MUTATION-OR-RANGE-REFUSAL`: Condition: `params.form` is `ReadSnapshot` and any operation in `params.view.operations` satisfies `operation.operation_kind().is_mutation()`, or any `RangeScan` carries `max_records == 0`, `max_records > MAX_SNAPSHOT_RETURNED_RECORDS` (`16`), or `start_key_inclusive.canonical_sort_bytes() > end_key_inclusive.canonical_sort_bytes()`.
//!   Decision: refuses mutating operations inside read-only snapshots and inverted or out-of-bounds range scans.
//!   Dependency: `StorageTableOperationView::operation_kind`, `StorageRecordOperationKind::is_mutation`, `StorageTableKeyView::canonical_sort_bytes`.
//!   Outcome: returns `Err(StorageDeclarationError::MutationInReadOnlySnapshot)` or `Err(StorageDeclarationError::InvalidRangeScanBounds)`.
//! - `BRANCH-TX-REQUEST-ENCODE-SCHEMA-KEY-OR-RECORD-REFUSAL`: Condition: any operation's `StorageTableKeyView` or `StorageTableRecordView` disagrees with `params.form.table_schema()`, carries an all-zero `64`-byte digest/key, zero timestamp (`< MIN_STORAGE_UNIX_MILLIS`), `canonical_data_bytes` outside `1..=MAX_TABLE_RECORD_VALUE_BYTES`, object byte length exceeding `MAX_STORED_OBJECT_BYTES`, `settlement_tier.is_some()` disagrees with `table_id == StateViews`, `stage_idempotency_key.is_some()` on a non-`Jobs` metadata row, or an embedded `EntitlementId`, `PrincipalId`, `ParameterSetDigest`, or `IntervalIndex` fails `decode_receipt` under the table schema's expected descriptor.
//!   Decision: validates every key, timestamp, byte ceiling, table-specific optional field, and embedded [`protocol_products::deployment_identity`] product wrapper before framing.
//!   Dependency: `EntitlementId::decode_receipt`, `PrincipalId::decode_receipt`, `ParameterSetDigest::decode_receipt`, `IntervalIndex::decode_receipt` from [`protocol_products::deployment_identity`].
//!   Outcome: returns `Err(StorageDeclarationError)` (`KeyDoesNotMatchTableSchema`, `RecordDoesNotMatchTableSchema`, `AllZeroBytes64Value`, `ZeroUnixMillisTimestamp`, `ObjectByteLengthExceedsMaximum`, `RecordPayloadLengthOutOfBounds`, or `DeploymentIdentity`).
//! - `BRANCH-TX-REQUEST-ENCODE-CIPHERTEXT-OR-CAS-DOMAIN-REFUSAL`: Condition: `CasIndex` carries a non-`CtMerkle512_4kV1` root or `tarball_byte_length == 0`, or `CiphertextIndex` (`SW-05@v2`) carries `ciphertext_root.scheme_id() != scheme_id`, `locators.len()` outside `1..=MAX_LOCATORS_PER_CIPHERTEXT`, any `SwarmLocatorProduct` failing `decode_receipt` or disagreeing with `(scheme_id, locator_kind)` or duplicating another locator, `held_sidecars.len() > MAX_HELD_SIDECARS_PER_CIPHERTEXT`, or any sidecar failing `ParameterSetDigest::decode_receipt`, disagreeing with `scheme_id`, or duplicating `parameter_set_digest`.
//!   Decision: enforces Option C1 universal `CtMerkle512_4kV1` on `CasIndex` and `SW-05@v2` multi-homed locator uniqueness, scheme alignment, and bounded sidecar invariants on `CiphertextIndex`.
//!   Dependency: `MerkleRoot::scheme_id` from [`protocol_products::merkle_commitment`], `DeploymentId::decode_receipt` and `ParameterSetDigest::decode_receipt` from [`protocol_products::deployment_identity`], `SwarmLocatorProduct::decode_receipt` from [`protocol_products::swarm_locators`].
//!   Outcome: returns `Err(StorageDeclarationError)` (`CasIndexRequiresCtMerkle512`, `ObjectByteLengthExceedsMaximum`, `InvalidCiphertextLocatorCount`, `DuplicateOrMismatchedCiphertextLocator`, `HeldSidecarsExceedMaximum`, `DuplicateOrMismatchedSidecarBinding`, `DeploymentIdentity`, or `SwarmLocators`).
//! - `BRANCH-TX-REQUEST-ENCODE-VALID`: Condition: `params.view` satisfies all fencing, batch, key, record, `SW-05@v2`, and embedded product invariants, and the checked `StorageEncodingVersion::V1`-prefixed canonical byte frame length is at most `MAX_STORAGE_TRANSACTION_REQUEST_ENCODED_BYTES`.
//!   Decision: serializes `[StorageEncodingVersion::V1.wire_code(), params.form.wire_code(), ..fencing_and_operations_bytes]` using `u32::try_from` and `usize::checked_add` sizing (returning `EncodedPayloadExceedsMaximum` if over `49_152` bytes) and stores `(params.form, canonical_bytes)` privately (`form(&self)` returning `self.form`).
//!   Dependency: `StorageEncodingVersion::wire_code`, `StorageTransactionForm::wire_code`.
//!   Outcome: returns `Ok(StorageTransactionRequestProduct)` (or `Err(StorageDeclarationError::EncodedPayloadExceedsMaximum { actual_bytes, max_bytes })`).
//! - `BRANCH-TX-REQUEST-DECODE-FORM-MISMATCH`: Condition: `self.form != params.accepted_form`.
//!   Decision: refuses wrapper whose form descriptor disagrees with `params.accepted_form` ahead of byte decoding.
//!   Dependency: none.
//!   Outcome: returns `Err(StorageDeclarationError::FormDescriptorMismatch)`.
//! - `BRANCH-TX-REQUEST-DECODE-EMPTY-OR-OVERSIZED-ENCODING`: Condition: `self.form == params.accepted_form` and `self.canonical_bytes.is_empty()` or `self.canonical_bytes.len() > MAX_STORAGE_TRANSACTION_REQUEST_ENCODED_BYTES`.
//!   Decision: refuses empty buffer lacking the leading version byte or oversized untrusted payload ahead of frame parsing.
//!   Dependency: none.
//!   Outcome: returns `Err(StorageDeclarationError::EmptyCanonicalEncoding)` or `Err(StorageDeclarationError::EncodedPayloadExceedsMaximum { actual_bytes, max_bytes: MAX_STORAGE_TRANSACTION_REQUEST_ENCODED_BYTES })`.
//! - `BRANCH-TX-REQUEST-DECODE-UNSUPPORTED-VERSION`: Condition: `self.form == params.accepted_form`, `self.canonical_bytes.len()` lies within `1..=MAX_STORAGE_TRANSACTION_REQUEST_ENCODED_BYTES`, and `StorageEncodingVersion::try_from_wire_code(self.canonical_bytes[0])` fails (`0_u8` or `2_u8..=u8::MAX`).
//!   Decision: refuses unrecognized or unretained encoding version as a value refusal ahead of frame decoding.
//!   Dependency: `StorageEncodingVersion::try_from_wire_code`.
//!   Outcome: returns `Err(StorageDeclarationError::UnsupportedEncodingVersion { wire_code: self.canonical_bytes[0] })`.
//! - `BRANCH-TX-REQUEST-DECODE-FRAME-OR-INVARIANT-REFUSAL`: Condition: `self.canonical_bytes[0]` admits `StorageEncodingVersion::V1`, and frame parsing encounters truncated/trailing bytes, unknown or mismatched header/identifier wire codes, invalid [`boundary_wrappers::idempotency_primitives`] or `protocol-products` reconstructions, domain invariant violations, or non-canonical `V1`-prefixed re-encoding.
//!   Decision: reconstructs embedded primitives and product wrappers through their `try_new` constructors, validates every transaction invariant, and verifies byte-for-byte canonical `V1`-prefixed re-encoding equality.
//!   Dependency: `StageIdempotencyKey::try_new`, `FencingToken::try_new`, `InputFingerprint::try_new` from [`boundary_wrappers::idempotency_primitives`], `MerkleRoot::try_new` from [`protocol_products::merkle_commitment`], `DeploymentId::try_new`, `ParameterSetDigest::try_new`, `PrincipalId::try_new`, `EntitlementId::try_new`, `IntervalIndex::try_new` from [`protocol_products::deployment_identity`], `SwarmLocatorProduct::try_new` from [`protocol_products::swarm_locators`].
//!   Outcome: returns `Err(StorageDeclarationError)` naming the violated framing, callee, or domain invariant.
//! - `BRANCH-TX-REQUEST-DECODE-VALID`: Condition: `self.form == params.accepted_form`, `self.canonical_bytes` carries `StorageEncodingVersion::V1`, decodes cleanly with all invariants satisfied, and canonical `V1`-prefixed re-encoding equals `self.canonical_bytes`.
//!   Decision: projects the validated fields into `StorageTransactionRequestView`.
//!   Dependency: `StorageTransactionRequestProduct::try_new`.
//!   Outcome: returns `Ok(DecodeStorageTransactionRequestSuccessReturn { view })`.
//!
//! Branches (`StorageTransactionResponseProduct::try_new`, `form`, and `decode_receipt`):
//! - `BRANCH-TX-RESPONSE-ENCODE-VARIANT-OR-INVARIANT-REFUSAL`: Condition: `params.view` arm disagrees with `params.form` (`SnapshotRecords` vs `CommittedWriteReceipt`), `SnapshotRecords` exceeds `MAX_SNAPSHOT_RETURNED_RECORDS`, contains mismatched key/record schemas, or fails strictly ascending `canonical_sort_bytes()` key order, or `CommittedWrite` violates `applied_operation_count` in `1..=MAX_TRANSACTION_OPERATIONS_U16`, `committed_at_unix_millis >= MIN_STORAGE_UNIX_MILLIS`, `authoritative_fencing_token.is_some() == params.form.is_fenced()`, or `retained_holding_kind.is_some()` restricted to `CiphertextIndex`.
//!   Decision: rejects mismatched response variant, unsorted/duplicate snapshot keys, or invalid write-commit metadata ahead of byte serialization.
//!   Dependency: `StorageTableKeyView::canonical_sort_bytes`, `StorageTransactionResultForm::is_fenced`, `StorageTransactionResultForm::table_schema`.
//!   Outcome: returns `Err(StorageDeclarationError)` (`FormDescriptorMismatch`, `SnapshotRecordCountExceedsMaximum`, `NonAscendingSnapshotRecordKeys`, `KeyDoesNotMatchTableSchema`, `RecordDoesNotMatchTableSchema`, `ZeroUnixMillisTimestamp`, or `InvalidCommittedWriteReceipt`).
//! - `BRANCH-TX-RESPONSE-ENCODE-VALID`: Condition: `params.view` matches `params.form` and passes all snapshot or write-commit invariants within `MAX_STORAGE_TRANSACTION_RESPONSE_ENCODED_BYTES`.
//!   Decision: serializes the `StorageEncodingVersion::V1`-prefixed canonical response frame via checked sizing and stores `(params.form, canonical_bytes)` privately (`form(&self)` returning `self.form`).
//!   Dependency: `StorageEncodingVersion::wire_code`, `StorageTransactionResultForm::wire_code`.
//!   Outcome: returns `Ok(StorageTransactionResponseProduct)` (or `Err(StorageDeclarationError::EncodedPayloadExceedsMaximum { actual_bytes, max_bytes })`).
//! - `BRANCH-TX-RESPONSE-DECODE-FORM-OR-INHERITANCE-REFUSAL`: Condition: `self.form != params.accepted_form`, or `params.expected_request_form` is `Some(request_form)` and `StorageTransactionResultForm::from_request_form(request_form) != params.accepted_form`.
//!   Decision: refuses form mismatch or violated output-form inheritance from `TransactionRequestSlot` before byte decoding.
//!   Dependency: `StorageTransactionResultForm::from_request_form`.
//!   Outcome: returns `Err(StorageDeclarationError::FormDescriptorMismatch)` or `Err(StorageDeclarationError::OutputFormInheritanceMismatch)`.
//! - `BRANCH-TX-RESPONSE-DECODE-EMPTY-OVERSIZED-OR-VERSION-REFUSAL`: Condition: form and inheritance match, and `self.canonical_bytes` is empty, exceeds `MAX_STORAGE_TRANSACTION_RESPONSE_ENCODED_BYTES`, or carries an unrecognized leading `StorageEncodingVersion` wire byte.
//!   Decision: enforces pre-parse byte bounds and retained encoding-version admission.
//!   Dependency: `StorageEncodingVersion::try_from_wire_code`.
//!   Outcome: returns `Err(StorageDeclarationError::EmptyCanonicalEncoding)`, `Err(StorageDeclarationError::EncodedPayloadExceedsMaximum { actual_bytes, max_bytes })`, or `Err(StorageDeclarationError::UnsupportedEncodingVersion { wire_code })`.
//! - `BRANCH-TX-RESPONSE-DECODE-FRAME-OR-INVARIANT-REFUSAL`: Condition: `self.canonical_bytes[0]` admits `StorageEncodingVersion::V1`, and frame decoding, embedded product/token reconstruction, ascending snapshot-key checks, write-receipt invariants, or canonical `V1`-prefixed re-encoding fails.
//!   Decision: enforces all response framing, callee constructor, and canonical re-encoding invariants fail-closed.
//!   Dependency: `FencingToken::try_new` from [`boundary_wrappers::idempotency_primitives`], `StorageTableKeyView::canonical_sort_bytes`, `StorageTransactionResponseProduct::try_new`.
//!   Outcome: returns `Err(StorageDeclarationError)`.
//! - `BRANCH-TX-RESPONSE-DECODE-VALID`: Condition: form, optional request-form inheritance, `StorageEncodingVersion::V1` framing, domain invariants, and canonical re-encoding all hold.
//!   Decision: constructs `StorageTransactionResponseView` for `params.accepted_form`.
//!   Dependency: `StorageTransactionResponseProduct::try_new`.
//!   Outcome: returns `Ok(DecodeStorageTransactionResponseSuccessReturn { view })`.
//!
//! Branches (`SingleUseStorageCheckpointTicket`, `SingleUseStorageCheckpointTicketCommitError`, and `StorageCheckpointInvocationInputs::validate_for_form`):
//! - `BRANCH-SINGLE-USE-TICKET-ENCODE-DISALLOWED-FORM-OR-INVALID-VIEW`: Condition: `params.checkpoint_form.single_use_ticket_form()` is `None` (`CreateCheckpoint`, `VerifyCheckpoint`, or `RollbackCheckpoint`), `params.view.presence_nonce == [0_u8; STORAGE_PRESENCE_NONCE_BYTES]`, `params.view.migration_target_commitment == [0_u8; STORAGE_BYTES64_WIDTH]`, or `params.view.issued_at_unix_millis < MIN_STORAGE_UNIX_MILLIS`.
//!   Decision: rejects non-migration checkpoint forms, all-zero presence nonces or target commitments, and zero issue timestamps ahead of `SingleUseWrapper` construction.
//!   Dependency: `StorageCheckpointForm::single_use_ticket_form`.
//!   Outcome: returns `Err(StorageDeclarationError::CheckpointFormDisallowsSingleUseTicket)`, `Err(StorageDeclarationError::AllZeroPresenceNonce)`, `Err(StorageDeclarationError::AllZeroBytes64Value)`, or `Err(StorageDeclarationError::ZeroUnixMillisTimestamp)`.
//! - `BRANCH-SINGLE-USE-TICKET-ENCODE-VALID`: Condition: `params.checkpoint_form` is `PrepareMigration` or `CommitMigration` and `params.view` carries non-zero `presence_nonce`, non-zero `migration_target_commitment`, and `issued_at_unix_millis >= MIN_STORAGE_UNIX_MILLIS`.
//!   Decision: serializes the exact `109`-byte `StorageEncodingVersion::V1`-prefixed canonical payload and wraps `SingleUseMaterial::Public(bytes)` via `SingleUseWrapper::try_new` under `SingleUseFormDescriptor::PublicUnscoped { material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce, declared_byte_length: SINGLE_USE_CHECKPOINT_TICKET_ENCODED_BYTES }`.
//!   Dependency: `StorageCheckpointForm::single_use_ticket_form`, `SingleUseWrapper::try_new` from [`boundary_wrappers::single_use_wrapper`].
//!   Outcome: returns `Ok(SingleUseStorageCheckpointTicket)` holding private `checkpoint_form` and move-only `SingleUseWrapper`.
//! - `BRANCH-SINGLE-USE-TICKET-DECODE-FORM-OR-WRAPPER-REFUSAL`: Condition: `self.checkpoint_form != params.accepted_form`, `params.accepted_form.single_use_ticket_form()` is `None`, or `self.wrapper.inspect_for_receipt(ReceiptInspectionParams { accepted_form: single_use_form })` returns `Err(error)`.
//!   Decision: refuses mismatched checkpoint form or `SingleUseWrapper` form mismatch without consuming `self`.
//!   Dependency: `StorageCheckpointForm::single_use_ticket_form`, `SingleUseWrapper::inspect_for_receipt` from [`boundary_wrappers::single_use_wrapper`].
//!   Outcome: returns `Err(StorageDeclarationError::FormDescriptorMismatch)`, `Err(StorageDeclarationError::CheckpointFormDisallowsSingleUseTicket)`, or `Err(StorageDeclarationError::SingleUseWrapper(error))`.
//! - `BRANCH-SINGLE-USE-TICKET-DECODE-VERSION-OR-DOMAIN-REFUSAL`: Condition: `self.wrapper.inspect_for_receipt(...)` borrows the `109`-byte slice, and `bytes[0]` fails `StorageEncodingVersion::try_from_wire_code`, header wire codes disagree with `params.accepted_form`, `presence_nonce` is all-zero, `migration_target_commitment` is all-zero, or `issued_at_unix_millis < MIN_STORAGE_UNIX_MILLIS`.
//!   Decision: validates leading encoding version, header tags, and non-zero nonce/commitment/timestamp invariants without consuming `self`.
//!   Dependency: `SingleUseWrapper::inspect_for_receipt`, `StorageEncodingVersion::try_from_wire_code`.
//!   Outcome: returns `Err(StorageDeclarationError)` (`UnsupportedEncodingVersion`, `UnknownWireCode`, `MalformedCanonicalFrame`, `AllZeroPresenceNonce`, `AllZeroBytes64Value`, or `ZeroUnixMillisTimestamp`).
//! - `BRANCH-SINGLE-USE-TICKET-DECODE-VALID`: Condition: `self.checkpoint_form == params.accepted_form` and `self.wrapper.inspect_for_receipt(...)` borrows a valid `StorageEncodingVersion::V1`-prefixed `109`-byte migration ticket payload.
//!   Decision: projects the borrowed bytes into `SingleUseCheckpointTicketView` without consuming `self`.
//!   Dependency: `SingleUseWrapper::inspect_for_receipt` from [`boundary_wrappers::single_use_wrapper`].
//!   Outcome: returns `Ok(SingleUseCheckpointTicketView)`.
//! - `BRANCH-SINGLE-USE-TICKET-COMMIT-PRE-CONSUME-OR-MODE-REFUSAL`: Condition: `self.decode_receipt(...)` fails before consumption, or `params.mode == SingleUseCommitMode::HolderAssistedGrantEmission` (refused by `SingleUseWrapper::commit` on `SingleUseScope::Unscoped`).
//!   Decision: preserves `self` unconsumed on pre-commit decode failure, or recovers the unconsumed `SingleUseWrapper` via `SingleUseCommitError::into_unconsumed` to reconstruct `self` intact inside `SingleUseStorageCheckpointTicketCommitError`.
//!   Dependency: `SingleUseStorageCheckpointTicket::decode_receipt`, `SingleUseWrapper::commit`, `SingleUseCommitError::into_unconsumed` from [`boundary_wrappers::single_use_wrapper`].
//!   Outcome: returns `Err(SingleUseStorageCheckpointTicketCommitError)` preserving unconsumed `self`.
//! - `BRANCH-SINGLE-USE-TICKET-COMMIT-SUCCESS`: Condition: `self.decode_receipt(...)` yields `ticket_view` and `params.mode` is `SingleUseCommitMode::DurableStoreCustody` or `SingleUseCommitMode::OutputEmission`.
//!   Decision: consumes `self.wrapper` via `SingleUseWrapper::commit(params)` scrubbing wrapped bytes on drop and returns the committed receipt paired with `self.checkpoint_form` and `ticket_view`.
//!   Dependency: `SingleUseStorageCheckpointTicket::decode_receipt`, `SingleUseWrapper::commit` from [`boundary_wrappers::single_use_wrapper`].
//!   Outcome: returns `Ok(SingleUseStorageCheckpointTicketCommitOutcome { commit_receipt, checkpoint_form, ticket_view })`.
//! - `BRANCH-SINGLE-USE-TICKET-DIAGNOSTICS-SOURCE-RECOVERY-AND-TEST-CT-EQ`: Condition: `SingleUseStorageCheckpointTicket`, `SingleUseStorageCheckpointTicketCommitError`, or `StorageCheckpointInvocationInputs` is formatted via `Debug`/`Display`, inspected via `reason`/`Error::source`, consumed via `into_unconsumed`, or compared under `#[cfg(any(test, feature = "test-support"))]`.
//!   Decision: `Debug`/`Display` emit only closed form descriptors and `reason` without reading wrapped bytes; `reason` borrows `&self.reason`, `Error::source` returns `Some(&self.reason)`, and `into_unconsumed` moves out `self.unconsumed`; under test configuration, `ct_eq`/`eq` combine bitwise form wire-code comparison with `SingleUseWrapper::ct_eq`.
//!   Dependency: `StorageCheckpointForm::wire_code`, `SingleUseWrapper::fmt`, `SingleUseWrapper::ct_eq`, `subtle::ConstantTimeEq::ct_eq`.
//!   Outcome: emits descriptor-only diagnostics, underlying error source, recovered ticket by move, or constant-time equality result.
//! - `BRANCH-CHECKPOINT-INVOCATION-VALIDATE-TICKET-OR-REQUEST-REFUSAL`: Condition: `self.request.decode_receipt(DecodeStorageCheckpointRequestParams { accepted_form })` fails, `accepted_form.requires_single_use_ticket()` is `true` while `self.migration_ticket` is `None` or fails `ticket.decode_receipt(DecodeSingleUseStorageCheckpointTicketParams { accepted_form })`, or `accepted_form.requires_single_use_ticket()` is `false` while `self.migration_ticket` is `Some(_)`.
//!   Decision: validates both `self.request` and `self.migration_ticket` presence/conformance by shared reference without consuming `self.migration_ticket`, leaving any single-use ticket intact for pre-effect error recovery.
//!   Dependency: `StorageCheckpointRequestProduct::decode_receipt`, `StorageCheckpointForm::requires_single_use_ticket`, `SingleUseStorageCheckpointTicket::decode_receipt`.
//!   Outcome: returns `Err(StorageDeclarationError)` (`MissingRequiredMigrationTicket`, `UnexpectedMigrationTicket`, or propagated decode refusal).
//! - `BRANCH-CHECKPOINT-INVOCATION-VALIDATE-SUCCESS`: Condition: `self.request.decode_receipt(...)` succeeds and `self.migration_ticket` matches `accepted_form.requires_single_use_ticket()` (passing `ticket.decode_receipt(...)` when `Some`).
//!   Decision: pairs the decoded `StorageCheckpointRequestView` and `Option<SingleUseCheckpointTicketView>` into `ValidatedCheckpointInvocationView` without consuming `self.migration_ticket`.
//!   Dependency: `StorageCheckpointRequestProduct::decode_receipt`, `SingleUseStorageCheckpointTicket::decode_receipt`.
//!   Outcome: returns `Ok(ValidatedCheckpointInvocationView { request_view, ticket_view })`.
//!
//! Branches (`StorageCheckpointRequestProduct` and `StorageCheckpointResponseProduct` `try_new`, `form`, and `decode_receipt`):
//! - `BRANCH-CHECKPOINT-REQUEST-ENCODE-REFUSAL`: Condition: `params.view.checkpoint_id_bytes64 == [0_u8; STORAGE_BYTES64_WIDTH]`, `params.view.requested_at_unix_millis < MIN_STORAGE_UNIX_MILLIS`, `params.view.table_schemas` is empty, exceeds `MAX_CHECKPOINT_TABLE_SCHEMAS`, or contains any schema whose `schema_version()` disagrees with `params.form.source_or_active_version()`.
//!   Decision: rejects zero checkpoint digest, zero timestamp, or empty/oversize/mismatched checkpoint table-schema sets ahead of byte serialization (while wire-frame `decode_receipt` still rejects duplicate or non-ascending raw wire codes when decoding `BTreeSet<StorageTableSchemaForm>`).
//!   Dependency: `StorageCheckpointForm::source_or_active_version`, `StorageTableSchemaForm::schema_version`.
//!   Outcome: returns `Err(StorageDeclarationError)` (`AllZeroBytes64Value`, `ZeroUnixMillisTimestamp`, or `InvalidCheckpointTableSchemaList`).
//! - `BRANCH-CHECKPOINT-REQUEST-ENCODE-VALID`: Condition: `params.view` carries non-zero `checkpoint_id_bytes64`, `requested_at_unix_millis >= MIN_STORAGE_UNIX_MILLIS`, and `1..=MAX_CHECKPOINT_TABLE_SCHEMAS` `BTreeSet` table schemas matching `params.form.source_or_active_version()` within `MAX_STORAGE_CHECKPOINT_REQUEST_ENCODED_BYTES`.
//!   Decision: serializes the `StorageEncodingVersion::V1`-prefixed canonical checkpoint-request frame in `BTreeSet` ascending `Ord` / `wire_code()` order using checked sizing and stores `(params.form, canonical_bytes)` privately (`form(&self)` returning `self.form`).
//!   Dependency: `StorageEncodingVersion::wire_code`, `StorageCheckpointForm::wire_code`, `StorageTableSchemaForm::wire_code`.
//!   Outcome: returns `Ok(StorageCheckpointRequestProduct)` (or `Err(StorageDeclarationError::EncodedPayloadExceedsMaximum { actual_bytes, max_bytes })`).
//! - `BRANCH-CHECKPOINT-REQUEST-DECODE-REFUSAL`: Condition: `self.form != params.accepted_form`, `self.canonical_bytes` is empty or exceeds `MAX_STORAGE_CHECKPOINT_REQUEST_ENCODED_BYTES`, `self.canonical_bytes[0]` fails `StorageEncodingVersion::try_from_wire_code`, or `V1` frame parsing, `StageIdempotencyKey`/`FencingToken`/`InputFingerprint` reconstruction, table-schema validation, or canonical `V1`-prefixed re-encoding fails.
//!   Decision: enforces form equality, pre-parse byte bounds, retained version admission, [`boundary_wrappers::idempotency_primitives`] constructors, table-schema invariants, and canonical re-encoding byte equality.
//!   Dependency: `StorageEncodingVersion::try_from_wire_code`, `StageIdempotencyKey::try_new`, `FencingToken::try_new`, `InputFingerprint::try_new` from [`boundary_wrappers::idempotency_primitives`], `StorageTableSchemaForm::try_from_wire_code`, `StorageCheckpointRequestProduct::try_new`.
//!   Outcome: returns `Err(StorageDeclarationError)`.
//! - `BRANCH-CHECKPOINT-REQUEST-DECODE-VALID`: Condition: `self.form == params.accepted_form`, `self.canonical_bytes` carries `StorageEncodingVersion::V1`, decodes cleanly with all checkpoint-request invariants satisfied, and canonical `V1`-prefixed re-encoding equals `self.canonical_bytes`.
//!   Decision: constructs `StorageCheckpointRequestView`.
//!   Dependency: `StorageCheckpointRequestProduct::try_new`.
//!   Outcome: returns `Ok(DecodeStorageCheckpointRequestSuccessReturn { view })`.
//! - `BRANCH-CHECKPOINT-RESPONSE-ENCODE-REFUSAL`: Condition: `params.view.checkpoint_id_bytes64 == [0_u8; STORAGE_BYTES64_WIDTH]`, `params.view.state_digest_bytes64 == [0_u8; STORAGE_BYTES64_WIDTH]`, `params.view.completed_at_unix_millis < MIN_STORAGE_UNIX_MILLIS`, or `params.view.verified_table_count` lies outside `1..=17`.
//!   Decision: rejects zero checkpoint/state digests, zero completion timestamp, or out-of-range verified table counts ahead of byte serialization.
//!   Dependency: none.
//!   Outcome: returns `Err(StorageDeclarationError)` (`AllZeroBytes64Value`, `ZeroUnixMillisTimestamp`, or `InvalidCheckpointResponseReceipt`).
//! - `BRANCH-CHECKPOINT-RESPONSE-ENCODE-VALID`: Condition: `params.view` carries non-zero `checkpoint_id_bytes64`, non-zero `state_digest_bytes64`, `completed_at_unix_millis >= MIN_STORAGE_UNIX_MILLIS`, and `verified_table_count` in `1..=17` within `MAX_STORAGE_CHECKPOINT_RESPONSE_ENCODED_BYTES`.
//!   Decision: serializes the `StorageEncodingVersion::V1`-prefixed canonical checkpoint-response frame using checked sizing and stores `(params.form, canonical_bytes)` privately (`form(&self)` returning `self.form`).
//!   Dependency: `StorageEncodingVersion::wire_code`, `StorageCheckpointResultForm::wire_code`.
//!   Outcome: returns `Ok(StorageCheckpointResponseProduct)` (or `Err(StorageDeclarationError::EncodedPayloadExceedsMaximum { actual_bytes, max_bytes })`).
//! - `BRANCH-CHECKPOINT-RESPONSE-DECODE-REFUSAL`: Condition: `self.form != params.accepted_form`, `params.expected_request_form` is `Some(request_form)` with `StorageCheckpointResultForm::from_request_form(request_form) != params.accepted_form`, `self.canonical_bytes` is empty or exceeds `MAX_STORAGE_CHECKPOINT_RESPONSE_ENCODED_BYTES`, `self.canonical_bytes[0]` fails `StorageEncodingVersion::try_from_wire_code`, or `V1` frame parsing, `FencingToken::try_new`, receipt bounds, or canonical re-encoding fails.
//!   Decision: enforces form equality, output-form inheritance from `CheckpointRequestSlot`, pre-parse byte bounds, retained version admission, `FencingToken` validation, and canonical re-encoding equality.
//!   Dependency: `StorageCheckpointResultForm::from_request_form`, `StorageEncodingVersion::try_from_wire_code`, `FencingToken::try_new` from [`boundary_wrappers::idempotency_primitives`], `StorageCheckpointResponseProduct::try_new`.
//!   Outcome: returns `Err(StorageDeclarationError)`.
//! - `BRANCH-CHECKPOINT-RESPONSE-DECODE-VALID`: Condition: form, optional request-form inheritance, `StorageEncodingVersion::V1` framing, receipt bounds, and canonical re-encoding all hold.
//!   Decision: constructs `StorageCheckpointResponseView` for `params.accepted_form`.
//!   Dependency: `StorageCheckpointResponseProduct::try_new`.
//!   Outcome: returns `Ok(DecodeStorageCheckpointResponseSuccessReturn { view })`.
//!
//! Branches (`keyed_digest` across all five storage boundary product wrappers):
//! - `BRANCH-PRODUCT-KEYED-DIGEST-CONTEXT-EXCEEDS-MAX`: Condition: `params.context.len() > MAX_STORAGE_DIGEST_CONTEXT_BYTES` (`16_370`) on any of the five product wrappers.
//!   Decision: rejects oversized caller context before assembling the domain-separated transcript buffer without consuming `self`.
//!   Dependency: none.
//!   Outcome: returns `Err(StorageDeclarationError::DigestContextExceedsMaximum { actual_bytes: params.context.len(), max_bytes: MAX_STORAGE_DIGEST_CONTEXT_BYTES })`.
//! - `BRANCH-PRODUCT-KEYED-DIGEST-TRANSCRIPT-OVERFLOW`: Condition: checked transcript framing converts `params.context.len()` or `encoded_bytes.len()` via `u32::try_from` or sums `STORAGE_PRODUCT_DIGEST_HEADER_BYTES`, `STORAGE_PRODUCT_DIGEST_LENGTH_PREFIX_BYTES`, `context_bytes`, `STORAGE_PRODUCT_DIGEST_LENGTH_PREFIX_BYTES`, and `encoding_bytes` via `usize::checked_add`, and any conversion or addition overflows (zero numeric `as`, zero bare `+`).
//!   Decision: checked conversion and addition refuse overflowing transcript dimensions ahead of buffer allocation.
//!   Dependency: `u32::try_from`, `usize::checked_add`.
//!   Outcome: returns `Err(StorageDeclarationError::DigestTranscriptLengthOverflow { context_bytes, encoding_bytes })`.
//! - `BRANCH-PRODUCT-KEYED-DIGEST-SECRET-WRAPPER-REFUSAL`: Condition: `params.context.len() <= MAX_STORAGE_DIGEST_CONTEXT_BYTES`, checked transcript sizing succeeds, and `params.secret.keyed_digest(...)` rejects `params.digest_key` (empty or exceeding `MAX_DIGEST_KEY_BYTE_LENGTH`).
//!   Decision: delegates `KMAC256` key-bound validation to `SecretWrapper::keyed_digest` without exposing raw secret bytes or consuming `self`.
//!   Dependency: `SecretWrapper::keyed_digest` from [`boundary_wrappers::secret_wrapper`].
//!   Outcome: returns `Err(StorageDeclarationError::SecretWrapper(error))` unchanged.
//! - `BRANCH-PRODUCT-KEYED-DIGEST-SUCCESS`: Condition: `params.context.len() <= MAX_STORAGE_DIGEST_CONTEXT_BYTES`, checked `u32::try_from` and `usize::checked_add` transcript sizing succeed, and `params.digest_key` satisfies `SecretWrapper::keyed_digest` bounds.
//!   Decision: frames injective transcript `[product_kind.wire_code(), form_wire_code] || context_len_u32.to_le_bytes() || params.context || encoding_len_u32.to_le_bytes() || encoded_bytes` (borrowing `SingleUseWrapper::expose_secret_bytes` on `SingleUseStorageCheckpointTicket`) under `STORAGE_DECLARATION_KEYED_DIGEST_CUSTOMIZATION` and computes a `64`-byte `NIST SP 800-185` `KMAC256` digest without exposing raw secret bytes or private encodings.
//!   Dependency: `SingleUseWrapper::expose_secret_bytes` from [`boundary_wrappers::single_use_wrapper`], `SecretWrapper::keyed_digest` from [`boundary_wrappers::secret_wrapper`].
//!   Outcome: returns `Ok(KeyedDigest)`.
//!
//! Branches (`StorageDeclarationError::fmt` for `std::fmt::Display` and `StorageDeclarationError::source` for `std::error::Error`):
//! - `BRANCH-ERROR-DISPLAY-SECRET-FREE`: Condition: any `StorageDeclarationError` variant is formatted via `std::fmt::Display`.
//!   Decision: exhaustive `match` renders canonical identifier spellings (`<Identifier>::name`, `CommitmentSchemeId::name`), wire codes, counts, byte lengths, or inner callee error messages with zero raw payload or secret bytes.
//!   Dependency: `<Identifier>::name`, `CommitmentSchemeId::name`, `SecretWrapperError::fmt`, `SingleUseWrapperError::fmt`, `IdempotencyPrimitiveError::fmt`, `DeploymentIdentityError::fmt`, `MerkleCommitmentError::fmt`, `SwarmLocatorsError::fmt`.
//!   Outcome: writes a secret-free diagnostic message and returns `std::fmt::Result`.
//! - `BRANCH-ERROR-SOURCE-DELEGATE`: Condition: `self` is `SecretWrapper(inner)`, `SingleUseWrapper(inner)`, `IdempotencyPrimitive(inner)`, `DeploymentIdentity(inner)`, `MerkleCommitment(inner)`, or `SwarmLocators(inner)`.
//!   Decision: exhaustive `match` surfaces the carried callee error reference unchanged via `std::error::Error::source`.
//!   Dependency: none.
//!   Outcome: returns `Some(inner)`.
//! - `BRANCH-ERROR-SOURCE-NONE`: Condition: `self` is any versioned-encoding, identifier, transcript, form-conformance, single-use ticket, or declaration `StorageDeclarationError` variant originating directly in `storage_port::declaration`.
//!   Decision: exhaustive `match` identifies zero underlying callee source.
//!   Dependency: none.
//!   Outcome: returns `None`.
//!
//! Branches (`#[cfg(any(test, feature = "test-support"))]` product form builders, shrinking malformed-encoding generators, and `run_storage_declaration_form_conformance`):
//! - `BRANCH-PROPTEST-VALID-FORM-BUILDERS`: Condition: caller requests `proptest` strategies or deterministic seeded sample batches across any closed variant of `StorageTransactionForm::ALL` (`51` forms), `StorageTransactionResultForm::ALL` (`51` forms), ticket-bearing `StorageCheckpointForm` (`12` forms), `StorageCheckpointForm::ALL` (`30` forms), or `StorageCheckpointResultForm::ALL` (`30` forms).
//!   Decision: generates valid `StorageEncodingVersion::V1`-prefixed product instances encoded exclusively through each product's `try_new` encoder covering every closed descriptor variant, declared count/byte/timestamp boundary extreme, `SW-05@v2` `Obligated`/`Voluntary` multi-homed `CiphertextIndex` and `CtMerkle512_4kV1` `CasIndex` cases, and seeded interior ranges.
//!   Dependency: `StorageTransactionRequestProduct::try_new`, `StorageTransactionResponseProduct::try_new`, `SingleUseStorageCheckpointTicket::try_new`, `StorageCheckpointRequestProduct::try_new`, `StorageCheckpointResponseProduct::try_new`.
//!   Outcome: returns `BoxedStrategy` or `Vec` of valid product instances that pass `decode_receipt` (and `commit` on `SingleUseStorageCheckpointTicket`).
//! - `BRANCH-PROPTEST-MALFORMED-ENCODING-GENERATORS@v2`: Condition: caller requests shrinking malformed-encoding `proptest` strategies under any valid form descriptor across the five owned boundary product wrappers.
//!   Decision: composes empty encodings, unsupported `StorageEncodingVersion` wire codes (`0_u8` and `2_u8..=u8::MAX`), `SingleUseFormDescriptor` mismatches on `SingleUseStorageCheckpointTicket`, truncated/trailing/over-ceiling byte frames, unknown wire codes, mismatched-form header-wire-code arms keeping `raw[1] != form.wire_code()`, and non-canonical re-encodings wrapped under the target valid descriptor.
//!   Every header-patched or body-mutated arm stamping `[StorageEncodingVersion::V1.wire_code(), form.wire_code()]` onto `raw[0..2]` constructs `raw[2..]` strictly from an incompatible fencing mode (`(other_form.mode(), other_form.requires_fencing_token()) != (form.mode(), form.requires_fencing_token())` on `StorageTransactionForm`) or a disjoint `StorageTableKeyView` / `StorageTableRecordView` / domain-invariant violation (mutations inside `ReadSnapshot`, non-`CtMerkle512_4kV1` `CasIndex` roots, duplicate or mismatched locators/sidecars/keys, zero `bytes64`/nonce/timestamp mutations).
//!   Never stamps `form.wire_code()` onto an arbitrary `other_form != form` body because sibling `SW-05@v2` `ReadSnapshot` `CiphertextIndex` variants `StorageTransactionForm::ALL[0]` and `ALL[1]` differing only in `SwarmLocatorKind` encode zero `SwarmLocatorProduct` bytes in `GetByKey` and `RangeScan` over `StorageTableKeyView::CiphertextRoot` and would otherwise yield valid frames for `form`.
//!   Dependency: `StorageEncodingVersion::wire_code`, `StorageTransactionForm::wire_code`, `StorageTransactionForm::mode`, `StorageTransactionForm::requires_fencing_token`, `SingleUseWrapper::try_new` from [`boundary_wrappers::single_use_wrapper`].
//!   Outcome: returns `BoxedStrategy` emitting shrinking malformed product instances refused by `decode_receipt`.
//! - `BRANCH-FORM-CONFORMANCE-RUNNER-VIOLATION@v2`: Condition: persisted regression replay (including `MalformedRejected` regression fixtures covering `StorageTransactionForm::ALL[0]` / `ALL[1]` and seed `5890546410361081527`), explicit empty-encoding or unsupported-version check, or seeded `proptest` execution in `run_storage_declaration_form_conformance` encounters a valid-form sample rejected by `decode_receipt` (`ValidRoundTrip`), a non-deterministic re-encoding (`DeterministicReencode`), an empty encoding not refused with `EmptyCanonicalEncoding` (`EmptyEncodingRefused`), an unsupported version byte not refused with `UnsupportedEncodingVersion` (`UnsupportedVersionRefused`), or a malformed-encoding sample accepted by `decode_receipt` (`MalformedRejected`).
//!   Decision: replays `payload.regression_cases` (including persisted `MalformedRejected` fixtures covering `StorageTransactionForm::ALL[0]` / `ALL[1]` and seed `5890546410361081527`, reconstructing `!Clone` `SingleUseStorageCheckpointTicket` samples per pass) and `FileFailurePersistence::SourceParallel("proptest-regressions")` fixtures ahead of explicit empty/version checks and new seeded cases, shrinks and persists the minimal failing case inside `storage-port`, and halts at the violated `StorageFormConformanceCheck`.
//!   Dependency: `StorageTransactionRequestProduct::decode_receipt`, `StorageTransactionResponseProduct::decode_receipt`, `SingleUseStorageCheckpointTicket::decode_receipt`, `StorageCheckpointRequestProduct::decode_receipt`, `StorageCheckpointResponseProduct::decode_receipt`, `arb_*`, `arb_malformed_*`.
//!   Outcome: returns `Err(StorageFormConformanceError)`.
//! - `BRANCH-FORM-CONFORMANCE-RUNNER-SUCCESS@v2`: Condition: every replayed regression case (including persisted `MalformedRejected` fixtures covering `StorageTransactionForm::ALL[0]` / `ALL[1]` and seed `5890546410361081527`), boundary sample, and seeded `proptest` sample across all closed form variants of all five owned product wrappers passes `ValidRoundTrip` and `DeterministicReencode` (plus `SingleUseStorageCheckpointTicket::commit`), every explicit empty-encoding and unsupported-version case refuses with `EmptyCanonicalEncoding` or `UnsupportedEncodingVersion`, and every shrinking malformed-encoding sample fails `decode_receipt`.
//!   Decision: completes all five `StorageFormConformanceCheck` variants across all five owned boundary product wrappers without discrepancy after replaying persisted regression fixtures ahead of seeded strategies.
//!   Dependency: `StorageTransactionRequestProduct::decode_receipt`, `StorageTransactionResponseProduct::decode_receipt`, `SingleUseStorageCheckpointTicket::decode_receipt`, `SingleUseStorageCheckpointTicket::commit`, `StorageCheckpointRequestProduct::decode_receipt`, `StorageCheckpointResponseProduct::decode_receipt`, `arb_*`, `arb_malformed_*`.
//!   Outcome: returns `Ok(StorageFormConformanceSuccessReturn { cases_verified })`.
//!
//! Branches (canonical closed-set ordering across all nineteen declaration identifier enums, all five form-descriptor enums, `StorageFormInheritanceRule`, `StorageStageOperationPlan`, `StoragePlanParams`, `StorageDeclaration`, and `#[cfg(any(test, feature = "test-support"))]` `StorageFormConformanceCheck`):
//! - `BRANCH-CLOSED-SET-ORDER`: Condition: closed-set values in `declaration` are compared through `PartialOrd` or `Ord` or collected into `BTreeSet`. Decision: derived `Ord` orders every closed set strictly in declaration and ascending `wire_code` order matching its `ALL` slice. Dependency: none. Outcome: returns `std::cmp::Ordering` with every `ALL` slice strictly ascending.

mod checkpoint_products;
mod declarations;
mod error_fmt;
mod forms;
mod forms_checkpoint;
mod forms_projections;
mod identifiers;
mod interface;
mod interface_checkpoint_products;
mod interface_forms;
mod interface_products;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(any(test, feature = "test-support"))]
mod mock_checkpoint_products;
#[cfg(any(test, feature = "test-support"))]
mod mock_conformance;
#[cfg(any(test, feature = "test-support"))]
mod mock_conformance_checks;
#[cfg(any(test, feature = "test-support"))]
mod mock_conformance_regressions;
#[cfg(any(test, feature = "test-support"))]
mod mock_conformance_runner;
#[cfg(any(test, feature = "test-support"))]
mod mock_declarations;
#[cfg(any(test, feature = "test-support"))]
mod mock_malformed;
#[cfg(any(test, feature = "test-support"))]
mod mock_malformed_checkpoint;
#[cfg(any(test, feature = "test-support"))]
mod mock_products;
#[cfg(any(test, feature = "test-support"))]
mod mock_proptest;
#[cfg(any(test, feature = "test-support"))]
mod mock_proptest_checkpoint;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_checkpoint_and_digest;
#[cfg(test)]
mod test_error_and_conformance;
#[cfg(test)]
mod test_forms_and_declarations;
#[cfg(test)]
mod test_tx_products;
#[cfg(test)]
mod test_tx_response;
mod tx_products;
mod tx_validation;
mod wire_codec;
mod wire_reader;

pub use self::interface::{
    MAX_CHECKPOINT_TABLE_SCHEMAS, MAX_HELD_SIDECARS_PER_CIPHERTEXT, MAX_LOCATORS_PER_CIPHERTEXT,
    MAX_SNAPSHOT_RETURNED_RECORDS, MAX_STORAGE_CHECKPOINT_REQUEST_ENCODED_BYTES,
    MAX_STORAGE_CHECKPOINT_RESPONSE_ENCODED_BYTES, MAX_STORAGE_DIGEST_CONTEXT_BYTES,
    MAX_STORAGE_TRANSACTION_REQUEST_ENCODED_BYTES, MAX_STORAGE_TRANSACTION_RESPONSE_ENCODED_BYTES,
    MAX_STORED_OBJECT_BYTES, MAX_TABLE_RECORD_VALUE_BYTES, MAX_TRANSACTION_OPERATIONS,
    MAX_TRANSACTION_OPERATIONS_U16, MIN_STORAGE_UNIX_MILLIS,
    SINGLE_USE_CHECKPOINT_TICKET_ENCODED_BYTES, STORAGE_BYTES64_WIDTH,
    STORAGE_DECLARATION_KEYED_DIGEST_CUSTOMIZATION, STORAGE_ENCODING_VERSION_TAG_BYTES,
    STORAGE_PRESENCE_NONCE_BYTES, STORAGE_PRODUCT_DIGEST_HEADER_BYTES,
    STORAGE_PRODUCT_DIGEST_LENGTH_PREFIX_BYTES, StorageBudgetDomain,
    StorageBudgetDomainAdmissionReturn, StorageCheckpointOperationKind,
    StorageCheckpointOperationKindAdmissionReturn, StorageCrashRepetitionBehavior,
    StorageCrashRepetitionBehaviorAdmissionReturn, StorageCrossSlotRelation,
    StorageCrossSlotRelationAdmissionReturn, StorageDeclarationDomain,
    StorageDeclarationDomainAdmissionReturn, StorageDeclarationError, StorageEncodingVersion,
    StorageEncodingVersionAdmissionReturn, StorageFinalityMode, StorageFinalityModeAdmissionReturn,
    StorageHoldingKind, StorageHoldingKindAdmissionReturn, StorageIdentifier,
    StorageIdentifierAdmissionReturn, StorageInheritedProperty,
    StorageInheritedPropertyAdmissionReturn, StorageInnerBackingKind,
    StorageInnerBackingKindAdmissionReturn, StorageInputSlot, StorageInputSlotAdmissionReturn,
    StorageIsolationLevel, StorageIsolationLevelAdmissionReturn, StorageProductKind,
    StorageProductKindAdmissionReturn, StorageRecordOperationKind,
    StorageRecordOperationKindAdmissionReturn, StorageRootIdentifier,
    StorageRootIdentifierAdmissionReturn, StorageSchemaVersion,
    StorageSchemaVersionAdmissionReturn, StorageTableId, StorageTableIdAdmissionReturn,
    StorageTransactionMode, StorageTransactionModeAdmissionReturn,
};
pub use self::interface_forms::{
    StorageCheckpointForm, StorageCheckpointFormAdmissionReturn, StorageCheckpointResultForm,
    StorageCheckpointResultFormAdmissionReturn, StorageDeclaration,
    StorageDeclarationConstructorParams, StorageDeclarationTryNewReturn,
    StorageFormInheritanceRule, StoragePlanParams, StoragePlanParamsConstructorParams,
    StoragePlanParamsTryNewReturn, StorageStageOperationPlan, StorageTableSchemaForm,
    StorageTableSchemaFormAdmissionReturn, StorageTransactionForm,
    StorageTransactionFormAdmissionReturn, StorageTransactionResultForm,
    StorageTransactionResultFormAdmissionReturn,
};
pub use self::interface_products::{
    CasIndexRecordView, CiphertextHoldingRecordView, DecodeSingleUseStorageCheckpointTicketParams,
    DecodeSingleUseStorageCheckpointTicketReturn, DecodeStorageCheckpointRequestParams,
    DecodeStorageCheckpointRequestReturn, DecodeStorageCheckpointRequestSuccessReturn,
    DecodeStorageCheckpointResponseParams, DecodeStorageCheckpointResponseReturn,
    DecodeStorageCheckpointResponseSuccessReturn, DecodeStorageTransactionRequestParams,
    DecodeStorageTransactionRequestReturn, DecodeStorageTransactionRequestSuccessReturn,
    DecodeStorageTransactionResponseParams, DecodeStorageTransactionResponseReturn,
    DecodeStorageTransactionResponseSuccessReturn, EntitlementStorageRecordView,
    HeldSidecarBindingView, PrincipalScopedMetadataRecordView, SingleUseCheckpointTicketView,
    SingleUseStorageCheckpointTicket, SingleUseStorageCheckpointTicketCommitError,
    SingleUseStorageCheckpointTicketCommitOutcome, SingleUseStorageCheckpointTicketCommitReturn,
    SingleUseStorageCheckpointTicketConstructorParams,
    SingleUseStorageCheckpointTicketTryNewReturn, StorageCanonicalKeyBytesReturn,
    StorageCheckpointInvocationInputs, StorageCheckpointRequestConstructorParams,
    StorageCheckpointRequestProduct, StorageCheckpointRequestTryNewReturn,
    StorageCheckpointRequestView, StorageCheckpointResponseConstructorParams,
    StorageCheckpointResponseProduct, StorageCheckpointResponseTryNewReturn,
    StorageCheckpointResponseView, StorageKeyedRecordEntryView, StorageProductKeyedDigestParams,
    StorageProductKeyedDigestReturn, StorageTableKeyView, StorageTableOperationView,
    StorageTableRecordView, StorageTransactionFencingView,
    StorageTransactionRequestConstructorParams, StorageTransactionRequestProduct,
    StorageTransactionRequestTryNewReturn, StorageTransactionRequestView,
    StorageTransactionResponseConstructorParams, StorageTransactionResponseProduct,
    StorageTransactionResponseTryNewReturn, StorageTransactionResponseView,
    TransactionalMetadataRecordView, ValidateCheckpointInvocationReturn,
    ValidatedCheckpointInvocationView,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    CasIndexRecordViewOverrides, CiphertextHoldingRecordViewOverrides,
    EntitlementStorageRecordViewOverrides, HeldSidecarBindingViewOverrides,
    PrincipalScopedMetadataRecordViewOverrides, StorageDeclarationConstructorParamsOverrides,
    StorageFormInheritanceRuleOverrides, StorageKeyedRecordEntryViewOverrides,
    StoragePlanParamsConstructorParamsOverrides, StorageProductKeyedDigestParamsOverrides,
    StorageStageOperationPlanOverrides, StorageTableKeyViewOverrides,
    StorageTableOperationViewOverrides, StorageTableRecordViewOverrides,
    StorageTransactionFencingViewOverrides, TransactionalMetadataRecordViewOverrides,
    build_cas_index_record_view, build_ciphertext_holding_record_view,
    build_entitlement_storage_record_view, build_held_sidecar_binding_view,
    build_principal_scoped_metadata_record_view, build_storage_declaration,
    build_storage_declaration_constructor_params, build_storage_form_inheritance_rule,
    build_storage_keyed_record_entry_view, build_storage_plan_params,
    build_storage_plan_params_constructor_params, build_storage_product_keyed_digest_params,
    build_storage_stage_operation_plan, build_storage_table_key_view,
    build_storage_table_operation_view, build_storage_table_record_view,
    build_storage_transaction_fencing_view, build_transactional_metadata_record_view,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_conformance::{
    StorageFormConformanceCheck, StorageFormConformanceDeps, StorageFormConformanceDepsOverrides,
    StorageFormConformanceError, StorageFormConformanceErrorOverrides, StorageFormConformanceFn,
    StorageFormConformanceParams, StorageFormConformanceParamsOverrides,
    StorageFormConformancePayload, StorageFormConformancePayloadOverrides,
    StorageFormConformanceRegressionCase, StorageFormConformanceRegressionCaseOverrides,
    StorageFormConformanceReturn, StorageFormConformanceSubject,
    StorageFormConformanceSuccessReturn, StorageFormConformanceSuccessReturnOverrides,
    build_storage_form_conformance_deps, build_storage_form_conformance_error,
    build_storage_form_conformance_params, build_storage_form_conformance_payload,
    build_storage_form_conformance_regression_case, build_storage_form_conformance_success_return,
    mock_run_storage_declaration_form_conformance,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_conformance_runner::run_storage_declaration_form_conformance;
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_malformed::{
    arb_malformed_single_use_storage_checkpoint_ticket,
    arb_malformed_single_use_storage_checkpoint_ticket_for_form,
    arb_malformed_storage_checkpoint_request, arb_malformed_storage_checkpoint_request_for_form,
    arb_malformed_storage_checkpoint_response, arb_malformed_storage_checkpoint_response_for_form,
    arb_malformed_storage_transaction_request, arb_malformed_storage_transaction_request_for_form,
    arb_malformed_storage_transaction_response,
    arb_malformed_storage_transaction_response_for_form,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_products::{
    DecodeSingleUseStorageCheckpointTicketParamsOverrides,
    DecodeStorageCheckpointRequestParamsOverrides,
    DecodeStorageCheckpointRequestSuccessReturnOverrides,
    DecodeStorageCheckpointResponseParamsOverrides,
    DecodeStorageCheckpointResponseSuccessReturnOverrides,
    DecodeStorageTransactionRequestParamsOverrides,
    DecodeStorageTransactionRequestSuccessReturnOverrides,
    DecodeStorageTransactionResponseParamsOverrides,
    DecodeStorageTransactionResponseSuccessReturnOverrides, SingleUseCheckpointTicketViewOverrides,
    SingleUseStorageCheckpointTicketCommitErrorOverrides,
    SingleUseStorageCheckpointTicketCommitOutcomeOverrides,
    SingleUseStorageCheckpointTicketConstructorParamsOverrides,
    StorageCheckpointInvocationInputsOverrides, StorageCheckpointRequestConstructorParamsOverrides,
    StorageCheckpointRequestViewOverrides, StorageCheckpointResponseConstructorParamsOverrides,
    StorageCheckpointResponseViewOverrides, StorageTransactionRequestConstructorParamsOverrides,
    StorageTransactionRequestViewOverrides, StorageTransactionResponseConstructorParamsOverrides,
    StorageTransactionResponseViewOverrides, ValidatedCheckpointInvocationViewOverrides,
    build_decode_single_use_storage_checkpoint_ticket_params,
    build_decode_storage_checkpoint_request_params,
    build_decode_storage_checkpoint_request_success_return,
    build_decode_storage_checkpoint_response_params,
    build_decode_storage_checkpoint_response_success_return,
    build_decode_storage_transaction_request_params,
    build_decode_storage_transaction_request_success_return,
    build_decode_storage_transaction_response_params,
    build_decode_storage_transaction_response_success_return,
    build_single_use_checkpoint_ticket_view, build_single_use_storage_checkpoint_ticket,
    build_single_use_storage_checkpoint_ticket_commit_error,
    build_single_use_storage_checkpoint_ticket_commit_outcome,
    build_single_use_storage_checkpoint_ticket_constructor_params,
    build_storage_checkpoint_invocation_inputs,
    build_storage_checkpoint_request_constructor_params, build_storage_checkpoint_request_product,
    build_storage_checkpoint_request_view, build_storage_checkpoint_response_constructor_params,
    build_storage_checkpoint_response_product, build_storage_checkpoint_response_view,
    build_storage_transaction_request_constructor_params,
    build_storage_transaction_request_product, build_storage_transaction_request_view,
    build_storage_transaction_response_constructor_params,
    build_storage_transaction_response_product, build_storage_transaction_response_view,
    build_validated_checkpoint_invocation_view,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_proptest::{
    StorageFormSampleParams, StorageFormSampleParamsOverrides,
    arb_single_use_storage_checkpoint_ticket, arb_single_use_storage_checkpoint_ticket_for_form,
    arb_storage_checkpoint_request, arb_storage_checkpoint_request_for_form,
    arb_storage_checkpoint_response, arb_storage_checkpoint_response_for_form,
    arb_storage_transaction_request, arb_storage_transaction_request_for_form,
    arb_storage_transaction_response, arb_storage_transaction_response_for_form,
    build_storage_checkpoint_request_form_samples, build_storage_checkpoint_response_form_samples,
    build_storage_form_sample_params, build_storage_transaction_request_form_samples,
    build_storage_transaction_response_form_samples,
};
