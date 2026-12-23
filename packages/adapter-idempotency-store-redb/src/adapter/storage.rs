//! Private `redb` `StorageBackend` snapshot engine and `stage_leases_and_outcomes` / `saga_runs` ACID table helpers for [`super`].

use std::io;
use std::sync::{Mutex, PoisonError, mpsc};

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;
use idempotency_store_port::declaration::IdempotencyNamespace;
use redb::{Database, ReadableDatabase, ReadableTable, StorageBackend, TableDefinition};

use crate::error::RedbStorageFailureKind;

use super::codec_rows::{decode_saga_row, decode_stage_row, encode_saga_row, encode_stage_row};
use super::codec_views::{decode_stage_key_bytes, encode_stage_key_bytes};
use super::interface::{
    AdapterBytesReturn, AdapterReadOnlyDatabaseReturn, SAGA_RUNS_TABLE_NAME,
    STAGE_LEASES_AND_OUTCOMES_TABLE_NAME, StoredSagaRow, StoredStageRow,
};

const STAGE_LEASES_AND_OUTCOMES_TABLE: TableDefinition<'_, &[u8], &[u8]> =
    TableDefinition::new(STAGE_LEASES_AND_OUTCOMES_TABLE_NAME);

const SAGA_RUNS_TABLE: TableDefinition<'_, &[u8], &[u8]> =
    TableDefinition::new(SAGA_RUNS_TABLE_NAME);

/// Zero-`Arc` in-memory `redb::StorageBackend` exporting the committed image bytes over an `mpsc::Sender` when dropped.
#[derive(Debug)]
struct SnapshotStorageBackend {
    bytes: Mutex<Vec<u8>>,
    export_tx: Mutex<Option<mpsc::Sender<Vec<u8>>>>,
}

impl SnapshotStorageBackend {
    fn new(initial_bytes: Vec<u8>, export_tx: Option<mpsc::Sender<Vec<u8>>>) -> Self {
        Self {
            bytes: Mutex::new(initial_bytes),
            export_tx: Mutex::new(export_tx),
        }
    }
}

impl Drop for SnapshotStorageBackend {
    fn drop(&mut self) {
        let sender = self
            .export_tx
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        if let Some(tx) = sender {
            let mut buf = self.bytes.lock().unwrap_or_else(PoisonError::into_inner);
            let exported = std::mem::take(&mut *buf);
            let _ = tx.send(exported);
        }
    }
}

impl StorageBackend for SnapshotStorageBackend {
    fn len(&self) -> Result<u64, io::Error> {
        let guard = self.bytes.lock().unwrap_or_else(PoisonError::into_inner);
        u64::try_from(guard.len())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "snapshot length overflow"))
    }

    fn read(&self, offset: u64, out: &mut [u8]) -> Result<(), io::Error> {
        let guard = self.bytes.lock().unwrap_or_else(PoisonError::into_inner);
        let start = usize::try_from(offset)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "offset overflow"))?;
        let end = start
            .checked_add(out.len())
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "read end overflow"))?;
        let slice = guard
            .get(start..end)
            .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "read out of bounds"))?;
        out.copy_from_slice(slice);
        Ok(())
    }

    fn set_len(&self, len: u64) -> Result<(), io::Error> {
        let target = usize::try_from(len)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "length overflow"))?;
        let mut guard = self.bytes.lock().unwrap_or_else(PoisonError::into_inner);
        guard.resize(target, 0_u8);
        Ok(())
    }

    fn sync_data(&self) -> Result<(), io::Error> {
        Ok(())
    }

    fn write(&self, offset: u64, data: &[u8]) -> Result<(), io::Error> {
        let start = usize::try_from(offset)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "offset overflow"))?;
        let end = start
            .checked_add(data.len())
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "write end overflow"))?;
        let mut guard = self.bytes.lock().unwrap_or_else(PoisonError::into_inner);
        if end > guard.len() {
            guard.resize(end, 0_u8);
        }
        let target = guard
            .get_mut(start..end)
            .ok_or_else(|| io::Error::other("write slice mismatch"))?;
        target.copy_from_slice(data);
        Ok(())
    }
}

fn open_read_db(snapshot: &[u8]) -> AdapterReadOnlyDatabaseReturn {
    let backend = SnapshotStorageBackend::new(snapshot.to_vec(), None);
    Database::builder()
        .open_read_only_with_backend(backend)
        .map_err(|_| RedbStorageFailureKind::DatabaseOpen)
}

/// Initializes a brand-new empty `redb` database image with both private tables created.
pub(super) fn create_empty_redb_snapshot() -> AdapterBytesReturn {
    let (tx, rx) = mpsc::channel();
    let backend = SnapshotStorageBackend::new(Vec::new(), Some(tx));
    let db = Database::builder()
        .create_with_backend(backend)
        .map_err(|_| RedbStorageFailureKind::DatabaseOpen)?;
    let write_txn = db
        .begin_write()
        .map_err(|_| RedbStorageFailureKind::TransactionLifecycle)?;
    {
        let _stage_table = write_txn
            .open_table(STAGE_LEASES_AND_OUTCOMES_TABLE)
            .map_err(|_| RedbStorageFailureKind::TableAccess)?;
        let _saga_table = write_txn
            .open_table(SAGA_RUNS_TABLE)
            .map_err(|_| RedbStorageFailureKind::TableAccess)?;
    }
    write_txn
        .commit()
        .map_err(|_| RedbStorageFailureKind::TransactionCommit)?;
    drop(db);
    rx.try_recv()
        .map_err(|_| RedbStorageFailureKind::TransactionCommit)
}

/// Validates that an on-disk snapshot opens cleanly as a `redb` database with both required tables.
pub(super) fn verify_loaded_redb_snapshot(snapshot: &[u8]) -> Result<(), RedbStorageFailureKind> {
    let db = open_read_db(snapshot)?;
    let read_txn = db
        .begin_read()
        .map_err(|_| RedbStorageFailureKind::TransactionLifecycle)?;
    let _stage_table = read_txn
        .open_table(STAGE_LEASES_AND_OUTCOMES_TABLE)
        .map_err(|_| RedbStorageFailureKind::TableAccess)?;
    let _saga_table = read_txn
        .open_table(SAGA_RUNS_TABLE)
        .map_err(|_| RedbStorageFailureKind::TableAccess)?;
    Ok(())
}

/// Reads and decodes one stage row from `stage_leases_and_outcomes` inside a `redb` read transaction.
pub(super) fn read_stage_row(
    snapshot: &[u8],
    namespace: &IdempotencyNamespace,
    stage_key: StageIdempotencyKey,
) -> Result<Option<StoredStageRow>, RedbStorageFailureKind> {
    let db = open_read_db(snapshot)?;
    let read_txn = db
        .begin_read()
        .map_err(|_| RedbStorageFailureKind::TransactionLifecycle)?;
    let table = read_txn
        .open_table(STAGE_LEASES_AND_OUTCOMES_TABLE)
        .map_err(|_| RedbStorageFailureKind::TableAccess)?;
    let key_bytes = encode_stage_key_bytes(stage_key);
    let value_opt = table
        .get(key_bytes.as_slice())
        .map_err(|_| RedbStorageFailureKind::KeyValueStorage)?;
    match value_opt {
        None => Ok(None),
        Some(guard) => Ok(Some(decode_stage_row(namespace, stage_key, guard.value())?)),
    }
}

/// Reads and decodes one saga row from `saga_runs` inside a `redb` read transaction.
pub(super) fn read_saga_row(
    snapshot: &[u8],
    namespace: &IdempotencyNamespace,
    run_key: StageIdempotencyKey,
) -> Result<Option<StoredSagaRow>, RedbStorageFailureKind> {
    let db = open_read_db(snapshot)?;
    let read_txn = db
        .begin_read()
        .map_err(|_| RedbStorageFailureKind::TransactionLifecycle)?;
    let table = read_txn
        .open_table(SAGA_RUNS_TABLE)
        .map_err(|_| RedbStorageFailureKind::TableAccess)?;
    let key_bytes = encode_stage_key_bytes(run_key);
    let value_opt = table
        .get(key_bytes.as_slice())
        .map_err(|_| RedbStorageFailureKind::KeyValueStorage)?;
    match value_opt {
        None => Ok(None),
        Some(guard) => Ok(Some(decode_saga_row(namespace, run_key, guard.value())?)),
    }
}

/// Scans `stage_leases_and_outcomes` in canonical ascending `StageIdempotencyKey` order strictly after `resume_after_key`.
pub(super) fn scan_stage_rows_after(
    snapshot: &[u8],
    namespace: &IdempotencyNamespace,
    resume_after_key: Option<StageIdempotencyKey>,
) -> Result<Vec<(StageIdempotencyKey, StoredStageRow)>, RedbStorageFailureKind> {
    let db = open_read_db(snapshot)?;
    let read_txn = db
        .begin_read()
        .map_err(|_| RedbStorageFailureKind::TransactionLifecycle)?;
    let table = read_txn
        .open_table(STAGE_LEASES_AND_OUTCOMES_TABLE)
        .map_err(|_| RedbStorageFailureKind::TableAccess)?;
    let mut out = Vec::new();
    let iter = table
        .iter()
        .map_err(|_| RedbStorageFailureKind::KeyValueStorage)?;
    for item in iter {
        let (k_guard, v_guard) = item.map_err(|_| RedbStorageFailureKind::KeyValueStorage)?;
        let key = decode_stage_key_bytes(k_guard.value())?;
        if let Some(cursor) = resume_after_key
            && key <= cursor
        {
            continue;
        }
        let row = decode_stage_row(namespace, key, v_guard.value())?;
        out.push((key, row));
    }
    Ok(out)
}

/// Scans `saga_runs` in canonical ascending `StageIdempotencyKey` order strictly after `resume_after_key`.
pub(super) fn scan_saga_rows_after(
    snapshot: &[u8],
    namespace: &IdempotencyNamespace,
    resume_after_key: Option<StageIdempotencyKey>,
) -> Result<Vec<(StageIdempotencyKey, StoredSagaRow)>, RedbStorageFailureKind> {
    let db = open_read_db(snapshot)?;
    let read_txn = db
        .begin_read()
        .map_err(|_| RedbStorageFailureKind::TransactionLifecycle)?;
    let table = read_txn
        .open_table(SAGA_RUNS_TABLE)
        .map_err(|_| RedbStorageFailureKind::TableAccess)?;
    let mut out = Vec::new();
    let iter = table
        .iter()
        .map_err(|_| RedbStorageFailureKind::KeyValueStorage)?;
    for item in iter {
        let (k_guard, v_guard) = item.map_err(|_| RedbStorageFailureKind::KeyValueStorage)?;
        let key = decode_stage_key_bytes(k_guard.value())?;
        if let Some(cursor) = resume_after_key
            && key <= cursor
        {
            continue;
        }
        let row = decode_saga_row(namespace, key, v_guard.value())?;
        out.push((key, row));
    }
    Ok(out)
}

/// Writes one stage row in a cloned `redb` write transaction, returning the new committed image bytes without mutating `snapshot`.
pub(super) fn write_stage_row_to_snapshot(
    snapshot: &[u8],
    stage_key: StageIdempotencyKey,
    row: &StoredStageRow,
) -> AdapterBytesReturn {
    let encoded = encode_stage_row(row)?;
    let key_bytes = encode_stage_key_bytes(stage_key);
    let (tx, rx) = mpsc::channel();
    let backend = SnapshotStorageBackend::new(snapshot.to_vec(), Some(tx));
    let db = Database::builder()
        .create_with_backend(backend)
        .map_err(|_| RedbStorageFailureKind::DatabaseOpen)?;
    let write_txn = db
        .begin_write()
        .map_err(|_| RedbStorageFailureKind::TransactionLifecycle)?;
    {
        let mut table = write_txn
            .open_table(STAGE_LEASES_AND_OUTCOMES_TABLE)
            .map_err(|_| RedbStorageFailureKind::TableAccess)?;
        let _ = table
            .insert(key_bytes.as_slice(), encoded.as_slice())
            .map_err(|_| RedbStorageFailureKind::KeyValueStorage)?;
    }
    write_txn
        .commit()
        .map_err(|_| RedbStorageFailureKind::TransactionCommit)?;
    drop(db);
    rx.try_recv()
        .map_err(|_| RedbStorageFailureKind::TransactionCommit)
}

/// Writes one saga row in a cloned `redb` write transaction, returning the new committed image bytes without mutating `snapshot`.
pub(super) fn write_saga_row_to_snapshot(
    snapshot: &[u8],
    run_key: StageIdempotencyKey,
    row: &StoredSagaRow,
) -> AdapterBytesReturn {
    let encoded = encode_saga_row(row)?;
    let key_bytes = encode_stage_key_bytes(run_key);
    let (tx, rx) = mpsc::channel();
    let backend = SnapshotStorageBackend::new(snapshot.to_vec(), Some(tx));
    let db = Database::builder()
        .create_with_backend(backend)
        .map_err(|_| RedbStorageFailureKind::DatabaseOpen)?;
    let write_txn = db
        .begin_write()
        .map_err(|_| RedbStorageFailureKind::TransactionLifecycle)?;
    {
        let mut table = write_txn
            .open_table(SAGA_RUNS_TABLE)
            .map_err(|_| RedbStorageFailureKind::TableAccess)?;
        let _ = table
            .insert(key_bytes.as_slice(), encoded.as_slice())
            .map_err(|_| RedbStorageFailureKind::KeyValueStorage)?;
    }
    write_txn
        .commit()
        .map_err(|_| RedbStorageFailureKind::TransactionCommit)?;
    drop(db);
    rx.try_recv()
        .map_err(|_| RedbStorageFailureKind::TransactionCommit)
}

/// Deletes a batch of stage keys in a single `redb` write transaction, returning the new committed image bytes.
pub(super) fn delete_stage_rows_in_snapshot(
    snapshot: &[u8],
    keys: &[StageIdempotencyKey],
) -> AdapterBytesReturn {
    let (tx, rx) = mpsc::channel();
    let backend = SnapshotStorageBackend::new(snapshot.to_vec(), Some(tx));
    let db = Database::builder()
        .create_with_backend(backend)
        .map_err(|_| RedbStorageFailureKind::DatabaseOpen)?;
    let write_txn = db
        .begin_write()
        .map_err(|_| RedbStorageFailureKind::TransactionLifecycle)?;
    {
        let mut table = write_txn
            .open_table(STAGE_LEASES_AND_OUTCOMES_TABLE)
            .map_err(|_| RedbStorageFailureKind::TableAccess)?;
        for key in keys {
            let key_bytes = encode_stage_key_bytes(*key);
            let _ = table
                .remove(key_bytes.as_slice())
                .map_err(|_| RedbStorageFailureKind::KeyValueStorage)?;
        }
    }
    write_txn
        .commit()
        .map_err(|_| RedbStorageFailureKind::TransactionCommit)?;
    drop(db);
    rx.try_recv()
        .map_err(|_| RedbStorageFailureKind::TransactionCommit)
}

/// Deletes a batch of saga keys in a single `redb` write transaction, returning the new committed image bytes.
pub(super) fn delete_saga_rows_in_snapshot(
    snapshot: &[u8],
    keys: &[StageIdempotencyKey],
) -> AdapterBytesReturn {
    let (tx, rx) = mpsc::channel();
    let backend = SnapshotStorageBackend::new(snapshot.to_vec(), Some(tx));
    let db = Database::builder()
        .create_with_backend(backend)
        .map_err(|_| RedbStorageFailureKind::DatabaseOpen)?;
    let write_txn = db
        .begin_write()
        .map_err(|_| RedbStorageFailureKind::TransactionLifecycle)?;
    {
        let mut table = write_txn
            .open_table(SAGA_RUNS_TABLE)
            .map_err(|_| RedbStorageFailureKind::TableAccess)?;
        for key in keys {
            let key_bytes = encode_stage_key_bytes(*key);
            let _ = table
                .remove(key_bytes.as_slice())
                .map_err(|_| RedbStorageFailureKind::KeyValueStorage)?;
        }
    }
    write_txn
        .commit()
        .map_err(|_| RedbStorageFailureKind::TransactionCommit)?;
    drop(db);
    rx.try_recv()
        .map_err(|_| RedbStorageFailureKind::TransactionCommit)
}

#[cfg(test)]
pub(super) fn overwrite_stage_fencing_token_for_test(
    adapter: &super::interface::RedbIdempotencyStoreAdapter,
    stage_key: StageIdempotencyKey,
    replacement: boundary_wrappers::idempotency_primitives::FencingToken,
) {
    let ns = adapter.holder_namespace().clone();
    let snap = adapter
        .coordinator
        .committed_snapshot_clone()
        .expect("snapshot must be loaded before overwriting fencing token");
    let mut row = read_stage_row(&snap, &ns, stage_key)
        .expect("read stage row succeeds")
        .expect("stage row exists");
    let StoredStageRow::InFlight(ref mut in_flight) = row else {
        panic!("expected InFlight stage row");
    };
    in_flight.lease = idempotency_store_port::declaration::InFlightStageLease::try_new(
        idempotency_store_port::declaration::InFlightStageLeaseConstructorParams {
            stage_key: in_flight.lease.namespaced_stage_key().clone(),
            active_fencing_token: replacement,
            lease_expires_at_unix_millis: in_flight.lease.lease_expires_at_unix_millis(),
        },
    )
    .expect("replacement lease valid");
    let updated =
        write_stage_row_to_snapshot(&snap, stage_key, &row).expect("write updated row succeeds");
    adapter.coordinator.set_committed_snapshot(updated);
}

#[cfg(test)]
pub(super) fn corrupt_stage_row_version_for_test(
    adapter: &super::interface::RedbIdempotencyStoreAdapter,
    stage_key: StageIdempotencyKey,
    corrupt_version: u8,
) {
    let snap = adapter
        .coordinator
        .committed_snapshot_clone()
        .expect("snapshot loaded");
    let key_bytes = encode_stage_key_bytes(stage_key);
    let (tx, rx) = mpsc::channel();
    let backend = SnapshotStorageBackend::new(snap, Some(tx));
    let db = Database::builder()
        .create_with_backend(backend)
        .expect("open db");
    let write_txn = db.begin_write().expect("begin write");
    {
        let mut table = write_txn
            .open_table(STAGE_LEASES_AND_OUTCOMES_TABLE)
            .expect("open table");
        let mut raw = table
            .get(key_bytes.as_slice())
            .expect("get")
            .expect("row present")
            .value()
            .to_vec();
        raw[0] = corrupt_version;
        let _ = table
            .insert(key_bytes.as_slice(), raw.as_slice())
            .expect("overwrite");
    }
    write_txn.commit().expect("commit");
    drop(db);
    let updated = rx.try_recv().expect("exported snapshot");
    adapter.coordinator.set_committed_snapshot(updated);
}
