# `storage-port/call` contract runners require stateful CAS/checkpoint staging and outer/inner metadata alignment

- **Kind:** conflicting planning sources / proposed correction
- **Source:** `gen-storage-port-sub` (`generate` on `packages/storage-port/src/port_substitute/mod.rs`)
- **Blocks:** `storage-port/port_substitute`, `storage-port/call` (build), `adapter-storage-redb`
- **Status:** `released`
- **Resolution:** Released by owner (`approved, released`) for `correction` on `packages/storage-port/src/call/mod.rs` and subsequent `generate` on `storage-port/port_substitute`.

## Discovery

Two committed planning sources for `storage-port/port_substitute` (`packages/storage-port/src/port_substitute/mod.rs` and `packages/storage-port/src/call/mod.rs`) conflict on how stateful `CompareAndSwapRecord`, checkpoint verification/migration/restore (`VerifyCheckpoint`, `CommitMigration`, `RollbackCheckpoint`), and inner-frame versus outer-payload metadata behave under `run_storage_producer_contract` and `run_storage_consumer_contract`:

1. `packages/storage-port/src/port_substitute/mod.rs`, `docs/planning/dependency-map/ledger-and-swarm-ports.md` (`XA-03`), and `packages/storage-port/src/declaration/mod.rs` require a faithful stateful transactional `IStoragePort` substitute and adapter that roll back and return `Err(StorageError)` (`StorageDisposition::ValueRefusal`, preserving unconsumed `StorageSingleUseInput` items by move) on `CompareAndSwapRecord` precondition mismatches and nonexistent `checkpoint_id_bytes64` / unprepared migration checkpoints, and encode `(idempotency_key, fencing_token, input_fingerprint)` inside canonical request frames matching outer `StoragePayload`.
2. `packages/storage-port/src/call/mod.rs` (`BRANCH-PRODUCER-CONTRACT-VIOLATION`, `BRANCH-PRODUCER-CONTRACT-SUCCESS`, `BRANCH-CONSUMER-CONTRACT-VIOLATION`, `BRANCH-CONSUMER-CONTRACT-SUCCESS`) feeds unseeded samples from `arb_storage_transaction_request_for_form` and `arb_storage_checkpoint_request_for_form` directly to `call_storage` and `IStoragePort::invoke` without decoding inner request metadata to align outer `StoragePayload` fields or staging prerequisite keys/checkpoints, classifying any `Err(StorageError)` across accepted forms as `ContractViolation`.

## Proposed Correction

Amend plan-only `packages/storage-port/src/call/mod.rs` (`BRANCH-PRODUCER-CONTRACT-VIOLATION`, `BRANCH-PRODUCER-CONTRACT-SUCCESS`, `BRANCH-CONSUMER-CONTRACT-VIOLATION`, `BRANCH-CONSUMER-CONTRACT-SUCCESS`, adding `StorageTransactionRequestProduct::{decode_receipt,try_new}` and `StorageCheckpointRequestProduct::{decode_receipt,try_new}` to `Dependency:` lists; no `@vN` bump needed while `storage-port/call` is plan-only) so that:

1. Valid-form `Fresh` samples decode generated request products to populate outer `StoragePayload` `(idempotency_key, fencing_token, input_fingerprint)` coherently with inner `StorageTransactionFencingView` / `StorageCheckpointRequestView` metadata.
2. Positive-emission transaction checks stage prerequisite key state via `StorageTransactionRequestProduct::try_new` ahead of `CompareAndSwapRecord` expectations (or normalize positive write batches so intra-batch CAS preconditions hold) while verifying unseeded CAS conflicts return `StorageDisposition::ValueRefusal` with move recovery of attached `StorageSingleUseInput` items.
3. Positive-emission and replay checkpoint checks execute prerequisite `CreateCheckpoint` ahead of `VerifyCheckpoint`/`RollbackCheckpoint` and `PrepareMigration` ahead of `CommitMigration` under the sample's `checkpoint_id_bytes64` whenever those mutating prerequisite forms are in `member.declaration.accepted_checkpoint_forms()`, and admit post-admission `StorageDisposition::ValueRefusal` with single-use move recovery when a holder-scoped declaration omits the mutating prerequisite form (e.g., `VerifyCheckpoint` on `ReadOnlyIdempotent`).
4. Once `documentation: storage-port/call` is amended and validated, re-dispatch `generate` on `storage-port/port_substitute`.
