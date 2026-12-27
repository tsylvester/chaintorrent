//! Private `redb::StorageBackend`, vendor-error confinement, `redb::TableDefinition` routing
//! across all 17 `StorageTableSchemaForm` tables, and internal `RedbEngineState` (`XA-03@v2`, `XA-04@v4`, `SW-05@v2`).

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::sync::{Arc, Mutex, PoisonError};

use boundary_wrappers::idempotency_primitives::{
    FencingToken, InputFingerprint, ObservedSettlementFactKind, SettlementOutcomeRecordVersion,
    StageIdempotencyKey,
};
use protocol_products::deployment_identity::{
    EntitlementIdFormDescriptor, PrincipalIdFormDescriptor,
};
use protocol_products::merkle_commitment::CommitmentSchemeId;
use protocol_products::swarm_locators::SwarmLocatorKind;
use redb::{
    CommitError, Database, DatabaseError, ReadableDatabase, ReadableTable, StorageBackend,
    StorageError as RedbVendorStorageError, TableDefinition, TableError, TransactionError,
};
use storage_port::declaration::{
    MIN_STORAGE_UNIX_MILLIS, STORAGE_BYTES64_WIDTH, StorageBudgetDomain,
    StorageKeyedRecordEntryView, StorageRootIdentifier, StorageSchemaVersion,
    StorageTableRecordView, StorageTableSchemaForm,
};
use storage_port::error::StorageFailedOperationForm;
use storage_port::port::StorageOutput;

use crate::error::{
    RedbCommitPhase, RedbEngineFailureKind, RedbEngineFailureStage, RedbStorageError,
};

use super::row_codec::encode_row_frame;
use super::row_decode::decode_row_frame;

const INITIAL_COMMIT_UNIX_MILLIS: u64 = 1_700_000_000_000;

pub(super) type TableRowMap = BTreeMap<Vec<u8>, StorageKeyedRecordEntryView>;
pub(super) type RootTablesSnapshot = BTreeMap<StorageTableSchemaForm, TableRowMap>;

#[derive(Debug)]
pub(super) struct BackingImageBuffer {
    pub(super) bytes: Vec<u8>,
    pub(super) fail_io: bool,
}

#[derive(Clone, Debug)]
pub(super) struct RedbBackingImageBackend {
    pub(super) inner: Arc<Mutex<BackingImageBuffer>>,
}

impl RedbBackingImageBackend {
    pub(super) fn new(fail_io: bool) -> (Self, Arc<Mutex<BackingImageBuffer>>) {
        let inner = Arc::new(Mutex::new(BackingImageBuffer {
            bytes: Vec::new(),
            fail_io,
        }));
        (
            Self {
                inner: Arc::clone(&inner),
            },
            inner,
        )
    }

    fn lock_buf(&self) -> std::sync::MutexGuard<'_, BackingImageBuffer> {
        match self.inner.lock() {
            Ok(guard) => guard,
            Err(poisoned) => PoisonError::into_inner(poisoned),
        }
    }
}

impl StorageBackend for RedbBackingImageBackend {
    fn len(&self) -> Result<u64, io::Error> {
        let guard = self.lock_buf();
        if guard.fail_io {
            return Err(io::Error::other("backing_io_fault"));
        }
        u64::try_from(guard.bytes.len())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "image_len_overflow"))
    }

    fn read(&self, offset: u64, out: &mut [u8]) -> Result<(), io::Error> {
        let guard = self.lock_buf();
        if guard.fail_io {
            return Err(io::Error::other("backing_io_fault"));
        }
        let start = usize::try_from(offset)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "offset_overflow"))?;
        let end = start
            .checked_add(out.len())
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "range_overflow"))?;
        if end > guard.bytes.len() {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "read_eof"));
        }
        out.copy_from_slice(&guard.bytes[start..end]);
        Ok(())
    }

    fn set_len(&self, len: u64) -> Result<(), io::Error> {
        let mut guard = self.lock_buf();
        if guard.fail_io {
            return Err(io::Error::other("backing_io_fault"));
        }
        let new_len = usize::try_from(len)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "len_overflow"))?;
        guard.bytes.resize(new_len, 0_u8);
        Ok(())
    }

    fn sync_data(&self) -> Result<(), io::Error> {
        let guard = self.lock_buf();
        if guard.fail_io {
            return Err(io::Error::other("backing_io_fault"));
        }
        Ok(())
    }

    fn write(&self, offset: u64, data: &[u8]) -> Result<(), io::Error> {
        let mut guard = self.lock_buf();
        if guard.fail_io {
            return Err(io::Error::other("backing_io_fault"));
        }
        let start = usize::try_from(offset)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "offset_overflow"))?;
        let end = start
            .checked_add(data.len())
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "range_overflow"))?;
        if end > guard.bytes.len() {
            guard.bytes.resize(end, 0_u8);
        }
        guard.bytes[start..end].copy_from_slice(data);
        Ok(())
    }
}

pub(super) const fn table_def_for_schema(
    table_schema: StorageTableSchemaForm,
) -> TableDefinition<'static, &'static [u8], &'static [u8]> {
    let name = match table_schema {
        StorageTableSchemaForm::CiphertextIndex {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            locator_kind: SwarmLocatorKind::BitTorrentV1,
            ..
        } => "v1_ciphertext_index_ctmerkle512_btv1",
        StorageTableSchemaForm::CiphertextIndex {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            locator_kind: SwarmLocatorKind::MerkleStreamNative,
            ..
        } => "v1_ciphertext_index_ctmerkle512_msnative",
        StorageTableSchemaForm::CiphertextIndex {
            scheme_id: CommitmentSchemeId::Blake3Bao1k,
            locator_kind: SwarmLocatorKind::BitTorrentV1,
            ..
        } => "v1_ciphertext_index_blake3bao1k_btv1",
        StorageTableSchemaForm::CiphertextIndex {
            scheme_id: CommitmentSchemeId::Blake3Bao1k,
            locator_kind: SwarmLocatorKind::MerkleStreamNative,
            ..
        } => "v1_ciphertext_index_blake3bao1k_msnative",
        StorageTableSchemaForm::CasIndex { .. } => "v1_cas_index",
        StorageTableSchemaForm::Entitlements {
            entitlement_id_form: EntitlementIdFormDescriptor::EvmUint256,
            ..
        } => "v1_entitlements_evm_uint256",
        StorageTableSchemaForm::Entitlements {
            entitlement_id_form: EntitlementIdFormDescriptor::ProtocolBytes64,
            ..
        } => "v1_entitlements_protocol_bytes64",
        StorageTableSchemaForm::Jobs { .. } => "v1_jobs",
        StorageTableSchemaForm::Resolutions { .. } => "v1_resolutions",
        StorageTableSchemaForm::Requests { .. } => "v1_requests",
        StorageTableSchemaForm::Independence { .. } => "v1_independence",
        StorageTableSchemaForm::StateViews { .. } => "v1_state_views",
        StorageTableSchemaForm::Settings {
            principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
            ..
        } => "v1_settings_evm_bytes20",
        StorageTableSchemaForm::Settings {
            principal_id_form: PrincipalIdFormDescriptor::ProtocolBytes64,
            ..
        } => "v1_settings_protocol_bytes64",
        StorageTableSchemaForm::Health { .. } => "v1_health",
        StorageTableSchemaForm::ConsentTrace {
            principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
            ..
        } => "v1_consent_trace_evm_bytes20",
        StorageTableSchemaForm::ConsentTrace {
            principal_id_form: PrincipalIdFormDescriptor::ProtocolBytes64,
            ..
        } => "v1_consent_trace_protocol_bytes64",
    };
    TableDefinition::new(name)
}

pub(super) fn map_redb_storage_error_kind(err: &RedbVendorStorageError) -> RedbEngineFailureKind {
    match err {
        RedbVendorStorageError::Corrupted(_) => RedbEngineFailureKind::CorruptedStore,
        RedbVendorStorageError::Io(io_err) if io_err.kind() == io::ErrorKind::StorageFull => {
            RedbEngineFailureKind::OutOfSpace
        }
        RedbVendorStorageError::PreviousIo => RedbEngineFailureKind::PreviousTransactionUncommitted,
        RedbVendorStorageError::LockPoisoned(_) => RedbEngineFailureKind::LockContention,
        RedbVendorStorageError::ValueTooLarge(_)
        | RedbVendorStorageError::Io(_)
        | RedbVendorStorageError::Backend(_)
        | RedbVendorStorageError::Unsupported
        | RedbVendorStorageError::DatabaseClosed
        | _ => RedbEngineFailureKind::IoFailure,
    }
}

pub(super) fn map_redb_database_error(
    store_root: StorageRootIdentifier,
    err: &DatabaseError,
) -> RedbStorageError {
    let kind = match err {
        DatabaseError::Storage(storage_err) => map_redb_storage_error_kind(storage_err),
        DatabaseError::DatabaseAlreadyOpen
        | DatabaseError::LockProtocolMismatch
        | DatabaseError::TransactionInProgress => RedbEngineFailureKind::LockContention,
        DatabaseError::UpgradeRequired(_) => RedbEngineFailureKind::UpgradeRequired,
        DatabaseError::RepairAborted | _ => RedbEngineFailureKind::CorruptedStore,
    };
    RedbStorageError::Engine {
        store_root,
        stage: RedbEngineFailureStage::DatabaseOpen,
        kind,
        phase: RedbCommitPhase::PreDurableWrite,
    }
}

pub(super) fn map_redb_transaction_error(
    store_root: StorageRootIdentifier,
    phase: RedbCommitPhase,
    err: &TransactionError,
) -> RedbStorageError {
    let kind = match err {
        TransactionError::Storage(storage_err) => map_redb_storage_error_kind(storage_err),
        TransactionError::ReadTransactionStillInUse(_) | TransactionError::WouldBlock => {
            RedbEngineFailureKind::LockContention
        }
        _ => RedbEngineFailureKind::IoFailure,
    };
    RedbStorageError::Engine {
        store_root,
        stage: RedbEngineFailureStage::TransactionBegin,
        kind,
        phase,
    }
}

pub(super) fn map_redb_table_error(
    store_root: StorageRootIdentifier,
    phase: RedbCommitPhase,
    err: &TableError,
) -> RedbStorageError {
    let kind = match err {
        TableError::Storage(storage_err) => map_redb_storage_error_kind(storage_err),
        TableError::TableTypeMismatch { .. }
        | TableError::TypeDefinitionChanged { .. }
        | TableError::TableIsMultimap(_)
        | TableError::TableIsNotMultimap(_) => RedbEngineFailureKind::SchemaMismatch,
        TableError::TableAlreadyOpen(_, _) => RedbEngineFailureKind::LockContention,
        TableError::TableDoesNotExist(_) | TableError::TableExists(_) | _ => {
            RedbEngineFailureKind::IoFailure
        }
    };
    RedbStorageError::Engine {
        store_root,
        stage: RedbEngineFailureStage::TableAccess,
        kind,
        phase,
    }
}

pub(super) fn map_redb_commit_error(
    store_root: StorageRootIdentifier,
    phase: RedbCommitPhase,
    err: &CommitError,
) -> RedbStorageError {
    let kind = match err {
        CommitError::Storage(storage_err) => map_redb_storage_error_kind(storage_err),
        CommitError::TransactionPoisoned => RedbEngineFailureKind::PreviousTransactionUncommitted,
        _ => RedbEngineFailureKind::IoFailure,
    };
    RedbStorageError::Engine {
        store_root,
        stage: RedbEngineFailureStage::CommitSync,
        kind,
        phase,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(super) struct StorageCheckpointKey {
    pub(super) store_root: StorageRootIdentifier,
    pub(super) checkpoint_id_bytes64: [u8; STORAGE_BYTES64_WIDTH],
}

#[derive(Clone, Debug)]
pub(super) enum StoredCheckpointRecord {
    ConsistentSnapshot {
        schema_version: StorageSchemaVersion,
        verified_table_count: u16,
        state_digest_bytes64: [u8; STORAGE_BYTES64_WIDTH],
        root_tables_snapshot: RootTablesSnapshot,
    },
    Migration {
        source_version: StorageSchemaVersion,
        target_version: StorageSchemaVersion,
        state_digest_bytes64: [u8; STORAGE_BYTES64_WIDTH],
        migration_target_commitment: [u8; STORAGE_BYTES64_WIDTH],
        prepare_presence_nonce: [u8; 32],
        committed: bool,
    },
}

#[derive(Clone, Debug)]
pub(super) enum IdempotencyRecord {
    ObservedFailure {
        operation_form: StorageFailedOperationForm,
        input_fingerprint: InputFingerprint,
        record_version: SettlementOutcomeRecordVersion,
        authoritative_fencing_token: FencingToken,
        settled_at_unix_millis: u64,
        observed_fact_kind: ObservedSettlementFactKind,
    },
    SettledOutput {
        operation_form: StorageFailedOperationForm,
        input_fingerprint: InputFingerprint,
        output: StorageOutput,
    },
}

impl IdempotencyRecord {
    pub(super) const fn operation_form(&self) -> StorageFailedOperationForm {
        match self {
            Self::ObservedFailure { operation_form, .. }
            | Self::SettledOutput { operation_form, .. } => *operation_form,
        }
    }

    pub(super) const fn input_fingerprint(&self) -> InputFingerprint {
        match self {
            Self::ObservedFailure {
                input_fingerprint, ..
            }
            | Self::SettledOutput {
                input_fingerprint, ..
            } => *input_fingerprint,
        }
    }
}

pub(super) struct RedbEngineState {
    pub(super) db: Database,
    pub(super) backing: Arc<Mutex<BackingImageBuffer>>,
    pub(super) active_schema_versions: BTreeMap<StorageRootIdentifier, StorageSchemaVersion>,
    pub(super) checkpoints: BTreeMap<StorageCheckpointKey, StoredCheckpointRecord>,
    pub(super) idempotency_records: BTreeMap<StageIdempotencyKey, IdempotencyRecord>,
    pub(super) table_domain_bytes: BTreeMap<StorageTableSchemaForm, u64>,
    pub(super) budget_domain_bytes: BTreeMap<StorageBudgetDomain, u64>,
    pub(super) highest_fencing_token: Option<FencingToken>,
    pub(super) next_commit_unix_millis: u64,
    pub(super) fs_fencing_token: FencingToken,
    pub(super) fs_call_sequence: u64,
}

impl RedbEngineState {
    pub(super) fn try_open(
        cache_size_bytes: u64,
        first_root: StorageRootIdentifier,
        fail_io_on_open: bool,
    ) -> Result<Self, RedbStorageError> {
        let (backend, backing) = RedbBackingImageBackend::new(fail_io_on_open);
        let cache_bytes = usize::try_from(cache_size_bytes).unwrap_or(usize::MAX);
        let db = Database::builder()
            .set_cache_size(cache_bytes)
            .create_with_backend(backend)
            .map_err(|err| map_redb_database_error(first_root, &err))?;

        let mut active_schema_versions = BTreeMap::new();
        for root in StorageRootIdentifier::ALL {
            active_schema_versions.insert(root, StorageSchemaVersion::V1);
        }
        let mut budget_domain_bytes = BTreeMap::new();
        for domain in StorageBudgetDomain::ALL {
            budget_domain_bytes.insert(domain, 0_u64);
        }

        Ok(Self {
            db,
            backing,
            active_schema_versions,
            checkpoints: BTreeMap::new(),
            idempotency_records: BTreeMap::new(),
            table_domain_bytes: BTreeMap::new(),
            budget_domain_bytes,
            highest_fencing_token: None,
            next_commit_unix_millis: INITIAL_COMMIT_UNIX_MILLIS.max(MIN_STORAGE_UNIX_MILLIS),
            fs_fencing_token: FencingToken::initial(),
            fs_call_sequence: 0_u64,
        })
    }

    pub(super) fn advance_commit_timestamp(&mut self, floor_hint: u64) -> u64 {
        let candidate = self
            .next_commit_unix_millis
            .saturating_add(1)
            .max(floor_hint)
            .max(MIN_STORAGE_UNIX_MILLIS);
        self.next_commit_unix_millis = candidate;
        candidate
    }

    pub(super) fn next_fs_persistence_ticket(&mut self) -> (u64, FencingToken) {
        self.fs_call_sequence = self.fs_call_sequence.saturating_add(1);
        let token = self.fs_fencing_token;
        if let Ok(advanced) = self.fs_fencing_token.advance() {
            self.fs_fencing_token = advanced;
        }
        (self.fs_call_sequence, token)
    }

    pub(super) fn backing_image_len(&self) -> u64 {
        let guard = match self.backing.lock() {
            Ok(guard) => guard,
            Err(poisoned) => PoisonError::into_inner(poisoned),
        };
        u64::try_from(guard.bytes.len()).unwrap_or(u64::MAX)
    }

    pub(super) fn read_table_rows(
        &self,
        table_schema: StorageTableSchemaForm,
    ) -> Result<TableRowMap, RedbStorageError> {
        let store_root = table_schema.store_root();
        let read_tx = self.db.begin_read().map_err(|err| {
            map_redb_transaction_error(store_root, RedbCommitPhase::PreDurableWrite, &err)
        })?;
        let def = table_def_for_schema(table_schema);
        let table = match read_tx.open_table(def) {
            Ok(table) => table,
            Err(TableError::TableDoesNotExist(_)) => return Ok(BTreeMap::new()),
            Err(err) => {
                return Err(map_redb_table_error(
                    store_root,
                    RedbCommitPhase::PreDurableWrite,
                    &err,
                ));
            }
        };
        let mut rows = BTreeMap::new();
        let iter = table.iter().map_err(|err| RedbStorageError::Engine {
            store_root,
            stage: RedbEngineFailureStage::TableAccess,
            kind: map_redb_storage_error_kind(&err),
            phase: RedbCommitPhase::PreDurableWrite,
        })?;
        for pair_res in iter {
            let (k_guard, v_guard) = pair_res.map_err(|err| RedbStorageError::Engine {
                store_root,
                stage: RedbEngineFailureStage::TableAccess,
                kind: map_redb_storage_error_kind(&err),
                phase: RedbCommitPhase::PreDurableWrite,
            })?;
            let entry = decode_row_frame(table_schema, v_guard.value())?;
            rows.insert(k_guard.value().to_vec(), entry);
        }
        Ok(rows)
    }

    pub(super) fn read_root_tables(
        &self,
        store_root: StorageRootIdentifier,
        accepted_schemas: &BTreeSet<StorageTableSchemaForm>,
    ) -> Result<RootTablesSnapshot, RedbStorageError> {
        let mut snapshot = BTreeMap::new();
        for &schema in accepted_schemas {
            if schema.store_root() == store_root {
                let rows = self.read_table_rows(schema)?;
                if !rows.is_empty() {
                    snapshot.insert(schema, rows);
                }
            }
        }
        Ok(snapshot)
    }

    pub(super) fn commit_table_rows(
        &mut self,
        table_schema: StorageTableSchemaForm,
        rows: &TableRowMap,
    ) -> Result<(), RedbStorageError> {
        let store_root = table_schema.store_root();
        let mut encoded_rows: Vec<(&[u8], Vec<u8>)> = Vec::with_capacity(rows.len());
        let mut domain_bytes = 0_u64;
        for (k, entry) in rows {
            let encoded = encode_row_frame(table_schema, entry)?;
            let row_bytes = match &entry.record {
                StorageTableRecordView::CasIndex(rec) => rec.tarball_byte_length,
                StorageTableRecordView::CiphertextHolding(rec) => rec.ciphertext_byte_length,
                StorageTableRecordView::Entitlement(_)
                | StorageTableRecordView::PrincipalScopedMetadata(_)
                | StorageTableRecordView::TransactionalMetadata(_) => {
                    u64::try_from(encoded.len()).unwrap_or(u64::MAX)
                }
            };
            domain_bytes = domain_bytes.saturating_add(row_bytes);
            encoded_rows.push((k.as_slice(), encoded));
        }

        let write_tx = self.db.begin_write().map_err(|err| {
            map_redb_transaction_error(store_root, RedbCommitPhase::PreDurableWrite, &err)
        })?;
        let def = table_def_for_schema(table_schema);
        {
            let mut table = write_tx.open_table(def).map_err(|err| {
                map_redb_table_error(store_root, RedbCommitPhase::PreDurableWrite, &err)
            })?;
            let existing_keys: Vec<Vec<u8>> = table
                .iter()
                .map_err(|err| RedbStorageError::Engine {
                    store_root,
                    stage: RedbEngineFailureStage::TableAccess,
                    kind: map_redb_storage_error_kind(&err),
                    phase: RedbCommitPhase::PreDurableWrite,
                })?
                .map(|r| r.map(|(k, _)| k.value().to_vec()))
                .collect::<Result<Vec<_>, _>>()
                .map_err(|err| RedbStorageError::Engine {
                    store_root,
                    stage: RedbEngineFailureStage::TableAccess,
                    kind: map_redb_storage_error_kind(&err),
                    phase: RedbCommitPhase::PreDurableWrite,
                })?;
            for old_key in existing_keys {
                let _ =
                    table
                        .remove(old_key.as_slice())
                        .map_err(|err| RedbStorageError::Engine {
                            store_root,
                            stage: RedbEngineFailureStage::TableAccess,
                            kind: map_redb_storage_error_kind(&err),
                            phase: RedbCommitPhase::PreDurableWrite,
                        })?;
            }
            for (k_slice, val_bytes) in &encoded_rows {
                let _ = table
                    .insert(*k_slice, val_bytes.as_slice())
                    .map_err(|err| RedbStorageError::Engine {
                        store_root,
                        stage: RedbEngineFailureStage::TableAccess,
                        kind: map_redb_storage_error_kind(&err),
                        phase: RedbCommitPhase::PreDurableWrite,
                    })?;
            }
        }
        write_tx.commit().map_err(|err| {
            map_redb_commit_error(store_root, RedbCommitPhase::InFlightCommit, &err)
        })?;

        self.table_domain_bytes.insert(table_schema, domain_bytes);
        self.recompute_budget_totals();
        Ok(())
    }

    pub(super) fn restore_root_tables(
        &mut self,
        store_root: StorageRootIdentifier,
        accepted_schemas: &BTreeSet<StorageTableSchemaForm>,
        snapshot: &RootTablesSnapshot,
    ) -> Result<(), RedbStorageError> {
        let empty = BTreeMap::new();
        for &schema in accepted_schemas {
            if schema.store_root() == store_root {
                let rows = snapshot.get(&schema).unwrap_or(&empty);
                self.commit_table_rows(schema, rows)?;
            }
        }
        Ok(())
    }

    fn recompute_budget_totals(&mut self) {
        for domain in StorageBudgetDomain::ALL {
            self.budget_domain_bytes.insert(domain, 0_u64);
        }
        for (&schema, &bytes) in &self.table_domain_bytes {
            let domain = schema.budget_domain();
            let entry = self.budget_domain_bytes.entry(domain).or_insert(0_u64);
            *entry = entry.saturating_add(bytes);
        }
    }
}
