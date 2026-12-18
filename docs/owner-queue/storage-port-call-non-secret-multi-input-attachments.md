# Proposed correction: attach strictly non-secret `StorageSingleUseInput` items on positive mutating transaction legs and empty attachments on `ReadSnapshot` in `storage-port/call` (`XA-03@v2`)

- **Kind:** proposed correction
- **Source:** `impl-storage-port-sub` (`implement` on `storage-port/port_substitute`) and `corr-propose-storage-port-call` (`correction` on the discovery report):

  > ### Discovery (`impl-storage-port-sub`)
  >
  > - **Discovery:** Every `StorageDeclaration` admitted by `accept_storage_forms` requires `StorageCrossSlotRelation::ZeroRawSecretAndZeroErrorPersistence`, under which compliant `IStoragePort` members (`InMemoryStoragePort` in `storage-port/port_substitute` and `adapter-storage-redb`) must refuse any fresh transaction carrying an attached `StorageSingleUseInput` where `secret_form().is_some()` (`StorageDisposition::ValueRefusal` with by-move `StorageSingleUseInput` recovery) and refuse any `ReadSnapshot` carrying non-empty `attached_unconsumed_inputs`.
  >   In built `packages/storage-port/src/call`, `contract_draws.rs` builds `build_multi_input_unconsumed(...)` with a secret-bearing `StorageSingleUseInput::BoundaryWrapper` (`SingleUseFormDescriptor::AssetScoped { secret_form: SecretFormDescriptor::IdentitySigningKey { declared_byte_length: 32 } }`, `secret_form().is_some()`), and `run_storage_consumer_contract` attaches it to positive accepted mutating transactions (`consumer_contract_accepted.rs`), valid-frame `CompareAndSwapRecord` conflict transactions (`consumer_contract_checks.rs`), and `2`-operation `max_batch_operations = 1` out-of-bounds checks including `ReadSnapshot` (`consumer_contract_bounds.rs`), while `ContractTestStoragePort::execute_fresh_transaction` omitted `ZeroRawSecretAndZeroErrorPersistence` secret-bearing attachment refusal and `ReadSnapshot` non-empty attachment refusal.
  >
  > ### Proposed Planning Update (`corr-propose-storage-port-call`)
  >
  > - **Planning-document edits (`docs/planning`) and research-area changes (`docs/research`):** None required.
  > - **Package build-manifest (`Cargo.toml`) and package-root (`src/lib.rs`) updates:** None required.
  > - **Coupled revision set:** **No** (`Coupled:` line: none). `storage-port/call` (`packages/storage-port/src/call`) is the sole affected built folder, and no exported type or function signature changes across folders.
  > - **Built folder module-documentation update — `storage-port/call` (`packages/storage-port/src/call/mod.rs`):**
  >   1. **Cross-references:** Unchanged.
  >   2. **`Requirements:` tags:**
  >      - Version `XA-03` -> `XA-03@v2`.
  >      - Update the `Obligation proof surface` `//!` bullet to cite `XA-03@v2` and state that positive mutating transaction multi-input combinations attach strictly non-secret `StorageSingleUseInput` items (`SingleUseStorageCheckpointTicket`, `SingleUseDeploymentId`, and `PublicUnscoped` `SingleUseWrapper` where `secret_form().is_none()`), `ReadSnapshot` positive and batch-bound checks carry empty `attached_single_use_inputs`, and `SecretWrapper`-backed `SingleUseWrapper` (`secret_form().is_some()`) transaction attachments and non-empty `ReadSnapshot` attachments are verified strictly as pre-custody `StorageDisposition::ValueRefusal` refusals with form-descriptor-only secret safety and intact by-move `StorageSingleUseInput` recovery (enforced identically by `call`'s `#[cfg(test)]` `IStoragePort` harness).
  >   3. **Branch contract tags (`Branches`):**
  >      - Keep `BRANCH-CALL-DEPS-TRY-NEW-DUPLICATE-IDENTIFIER` through `BRANCH-CONSUMER-CONTRACT-INVALID-PARAMS-OR-UNSELECTED-MEMBER` and `BRANCH-CLOSED-SET-ORDER` unchanged.
  >      - Version `BRANCH-CONSUMER-CONTRACT-VIOLATION` -> `BRANCH-CONSUMER-CONTRACT-VIOLATION@v2`:
  >        - Under `AcceptedFormsAndMultiInputCombinationsSucceed`: positive `ReadSnapshot` legs carry empty `attached_single_use_inputs` (`0` items), while positive mutating transaction legs (`AtomicWrite`, `LeaseFencedAtomicWrite`) attach multi-input single-use combinations composed strictly of non-secret `StorageSingleUseInput` items (`secret_form().is_none()`: `SingleUseDeploymentId`, `SingleUseStorageCheckpointTicket`, and `PublicUnscoped` `SingleUseWrapper` wrapping `SingleUseMaterial::Public`).
  >        - Under `DeclaredBoundsAdmittedAndOutOfBoundsRefused`: `ReadSnapshot` in-bound and out-of-bounds (`operations.len() > max_batch_operations`) legs carry empty `attached_single_use_inputs` (`0` items), while mutating transaction in-bound and out-of-bounds legs attach strictly non-secret `StorageSingleUseInput` items (`secret_form().is_none()`).
  >        - Under `MalformedEncodingsRefusedWithSingleUseRecovery`: valid-frame `CompareAndSwapRecord` precondition conflict transactions attach strictly non-secret `StorageSingleUseInput` items (`secret_form().is_none()`); dedicated attachment-refusal cases present valid-frame accepted `StorageTransactionForm` requests carrying a secret-bearing `StorageSingleUseInput::BoundaryWrapper` (`secret_form().is_some()`, refused under `ZeroRawSecretAndZeroErrorPersistence`) and valid-frame accepted `ReadSnapshot` requests carrying non-empty `attached_single_use_inputs`, verifying `StorageDisposition::ValueRefusal` and intact constant-time-verified by-move recovery of all attached `StorageSingleUseInput` items.
  >      - Version `BRANCH-CONSUMER-CONTRACT-SUCCESS` -> `BRANCH-CONSUMER-CONTRACT-SUCCESS@v2`:
  >        - Completes all four `StorageConsumerContractCheck` variants with non-secret multi-input attachments on positive/bound/CAS-conflict mutating transaction legs, empty attachments on `ReadSnapshot` positive/bound legs, and `StorageDisposition::ValueRefusal` with intact single-use move recovery on secret-bearing transaction attachments (`secret_form().is_some()`) and non-empty `ReadSnapshot` attachments.

- **Blocks:** `packages/storage-port/src/call`, `packages/storage-port/src/port_substitute`
- **Status:** `released`
