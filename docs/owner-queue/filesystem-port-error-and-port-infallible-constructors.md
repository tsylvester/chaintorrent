# Proposed correction: add infallible constructors to `filesystem-port/error` and owning-folder narrowings in `boundary-wrappers/idempotency_primitives` and `protocol-products/merkle_commitment`

- **Kind:** proposed correction
- **Source:** `val-r2-filesystem-port-call` (`validate` on `filesystem-port/call` in `.agent/worktrees/impl-filesystem-port-call`) and `corr-propose-filesystem-port-error` (`correction` on the discovery report):

  > ### Discovery (`val-r2-filesystem-port-call`)
  >
  > - **Locations & rules failed:**
  >   - `packages/filesystem-port/src/call/call_checks.rs` lines 113, 123, 135 (`sanitize_stage_error_context`) and lines 147, 154, 161 (`construct_call_error`), plus `packages/filesystem-port/src/call/mod.rs` lines 21, 68, 72, 76, 80, 84, 88, 92, 96, 100, 104, and 112;
  >   - already-built `packages/filesystem-port/src/error/mod.rs` lines 33, 37, and 41 (`packages/filesystem-port/src/error/interface.rs` lines 142–167, 256–263, 377–390; `context_and_recovery.rs` lines 24 and 290; `family_error.rs` line 22);
  >   - already-built `packages/filesystem-port/src/port/envelopes_and_context.rs` lines 43–48 and `packages/filesystem-port/src/port/mod.rs` line 100.
  >   - Fails `docs/agents/standards/code/composition/classes.md` lines 46–55 (`"Infallible constructors returning Self, each taking one typed params object whose types make every invariant hold by construction — closed sums whose arms admit only valid combinations, narrowed subsets of closed sets, and validated owned values ... The body is an exhaustive mapping with no run-time check, unwrap, expect, or panic! (see strict-typing); it never takes try_new's params object and never defaults or backfills a field."` and `"Production code that builds an owned value from typed state uses an infallible constructor or a narrowing, never try_new, so every state it produces — every family error a family call or port member returns, for example (see family-port-acceptance-signatures) — is reachable through one."`), `docs/agents/standards/code/types/strict-typing.md` lines 5 and 7, `docs/agents/standards/code/errors-and-returns/surfaced-never-altered.md` lines 5–6, and `docs/agents/standards/code/errors-and-returns/orchestrator-error-and-recovery.md` line 7.
  > - **Search patterns and paths searched:**
  >   - Grepped `from_pre_custody|from_member_source|from_refusal_detail` across `packages/` (found infallible family-error and context constructors in `packages/idempotency-store-port/src/error/mod.rs`, `packages/storage-port/src/error/mod.rs`, `packages/seed-host-port/src/error/infallible_error.rs`, `packages/kem-port/src/error/mod.rs`, and `packages/entropy-port/src/error/interface.rs`; zero matches in `packages/filesystem-port/src/error`).
  >   - Grepped `unreachable!` across `packages/` (zero matches in production code anywhere in the main checkout; two production matches in `.agent/worktrees/impl-filesystem-port-call/packages/filesystem-port/src/call/call_checks.rs` at lines 135 and 161).
  >   - Grepped `try_new` across `packages/filesystem-port/src/` (confirmed `FilesystemStageErrorContext`, `FilesystemRecoveredInputs`, and `FilesystemError` in `packages/filesystem-port/src/error` expose `try_new` alone with `pub(super)` fields and zero infallible constructors, forcing `packages/filesystem-port/src/port/envelopes_and_context.rs:43` to call `FilesystemRecoveredInputs::try_new(...).ok()` and `packages/filesystem-port/src/call/call_checks.rs:113–166` to call `FilesystemStageErrorContext::try_new` and `FilesystemError::try_new` with field-healing fallbacks that drop `construction_err.unconsumed_inputs` on `Err` and end in panicking `unreachable!` arms).
  >
  > ### Proposed Planning Update (`corr-propose-filesystem-port-error`)
  >
  > #### 1. Planning-Document (`docs/planning`) and Research-Area (`docs/research`) Edits
  >
  > - **`docs/planning`:** None. Existing source-unit rows and ownership sections in `docs/planning/dependency-map/foundation-and-core-primitives.md` (`boundary-wrappers/idempotency_primitives` and `protocol-products/merkle_commitment`), `docs/planning/dependency-map/process-and-custody-ports.md` (`filesystem-port/{declaration,error,port,acceptance,call,reconcile,port_substitute}`), and `docs/planning/milestones.md` already match all package/folder edges and responsibilities.
  > - **`docs/research`:** None.
  >
  > #### 2. Build-Manifest (`Cargo.toml`), Package-Root (`src/lib.rs`), and `filesystem-port/declaration` Verification
  >
  > - **`packages/filesystem-port/Cargo.toml` and `packages/filesystem-port/src/lib.rs`:** Confirmed `tracing = { version = "0.1", default-features = false, features = ["std"] }` is already declared in `[dependencies]`, `proptest` and `subtle` are already wired under `test-support` and `[dev-dependencies]` alongside `boundary-wrappers`, `idempotency-store-port`, and `protocol-products`, and all seven flat child folders are already declared in `src/lib.rs`. Zero `Cargo.toml` or `src/lib.rs` edits are required in `filesystem-port`, `boundary-wrappers`, or `protocol-products`.
  > - **`packages/filesystem-port/src/declaration`:** Confirmed `filesystem-port/declaration` owns closed identifiers, payload-independent form descriptors, finality declarations, stage plan parameters, and member declarations (zero boundary product wrappers holding private canonical wire encodings or receipt decoders — all consumed product wrappers and their `arb_malformed_*` shrinking malformed-encoding generators live in `protocol-products/{deployment_identity,merkle_commitment}` and `boundary-wrappers/{secret_wrapper,single_use_wrapper}`), and already exports all seven deterministic seeded multi-sample `proptest` descriptor/plan/declaration strategies (`arb_filesystem_path_form_descriptor`, `arb_principal_permission_form_descriptor_for_scope`, `arb_atomic_write_form_descriptor`, `arb_filesystem_finality_declaration`, `arb_filesystem_input_slot_forms`, `arb_filesystem_stage_plan_params`, and `arb_filesystem_declaration`) behind `#[cfg(any(test, feature = "test-support"))]`. Zero planning update is required on `filesystem-port/declaration`.
  >
  > #### 3. Coupled Revision Set Status
  >
  > - **Coupled revision set:** **No** (`Coupled:` lines omitted on all folders). Every upstream built-folder addition (`boundary-wrappers/idempotency_primitives`, `protocol-products/merkle_commitment`, and `filesystem-port/error`) is strictly additive and preserves all existing types, constructors, and error enum variants intact, and `filesystem-port/port` preserves its public signatures while replacing internal `FilesystemRecoveredInputs::try_new(...).ok()` calls, so each built folder revises and commits independently in bottom-up dependency order (`{boundary-wrappers/idempotency_primitives, protocol-products/merkle_commitment}` → `filesystem-port/error` → `filesystem-port/port`), followed by `implement` / `revise` on plan-only `filesystem-port/call`.
  >
  > #### 4. Built-Folder and Plan-Only Module-Documentation Updates
  >
  > ##### A. Built folder `boundary-wrappers/idempotency_primitives` (`packages/boundary-wrappers/src/idempotency_primitives/mod.rs`)
  >
  > - **Cross-references:** Unchanged (`[`crate::secret_wrapper`]`).
  > - **`Requirements:` tags:** Version `XA-03@v3` → `XA-03@v4`.
  > - **Architectural surface additions:**
  >   - Closed non-`SagaRun` execution-scope subset `ExecutionIdempotencyScopeKind` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`) enumerating `StageExecution`, `InnerFamilyCall`, `SagaCompensation`, and `SagaFinalizer`, with `ExecutionIdempotencyScopeKind::ALL` (`[Self; 4]` in ascending `Ord` order), total canonical spelling `const fn name(self) -> &'static str` (`"stage_execution"`, `"inner_family_call"`, `"saga_compensation"`, `"saga_finalizer"`), and total infallible widening `const fn into_scope_kind(self) -> IdempotencyScopeKind`.
  >   - Narrowed non-`SagaRun` key `ExecutionStageIdempotencyKey` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`) holding private `scope_kind: ExecutionIdempotencyScopeKind`, non-zero `correlation_id: [u8; CORRELATION_ID_BYTE_LENGTH]`, non-zero `stage_identity_digest: [u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH]`, and `issued_at_unix_millis: u64` (`>= MIN_ISSUED_AT_UNIX_MILLIS`), constructed via `ExecutionStageIdempotencyKey::try_new(params: ExecutionStageIdempotencyKeyConstructorParams) -> ExecutionStageIdempotencyKeyReturn` (`Result<ExecutionStageIdempotencyKey, IdempotencyPrimitiveError>`, reusing `ZeroCorrelationId`, `ZeroStageIdentityDigest`, and `ZeroIssueTimestamp`) or narrowed from a validated `StageIdempotencyKey` via `StageIdempotencyKey::into_narrowing(self) -> StageIdempotencyKeyNarrowing`, and exposing `const fn execution_scope_kind(&self) -> ExecutionIdempotencyScopeKind`, `const fn scope_kind(&self) -> IdempotencyScopeKind`, `const fn correlation_id(&self) -> &[u8; CORRELATION_ID_BYTE_LENGTH]`, `const fn stage_identity_digest(&self) -> &[u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH]`, `const fn issued_at_unix_millis(&self) -> u64`, and infallible widening `const fn into_stage_idempotency_key(self) -> StageIdempotencyKey`.
  >   - Closed consuming key-narrowing sum `StageIdempotencyKeyNarrowing` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`) enumerating `SagaRun(StageIdempotencyKey)` and `Execution(ExecutionStageIdempotencyKey)`, returned by `StageIdempotencyKey::into_narrowing(self) -> StageIdempotencyKeyNarrowing` via one exhaustive consuming `match` on `self.scope_kind` checking nothing again.
  >   - Behind `#[cfg(any(test, feature = "test-support"))]`: `ExecutionStageIdempotencyKeyConstructorParamsOverrides`, `build_execution_stage_idempotency_key_constructor_params`, and `build_execution_stage_idempotency_key` (with zero enum builder on `StageIdempotencyKeyNarrowing`).
  > - **Branch contract updates:**
  >   - Version `BRANCH-CLOSED-SET-ORDER` → `BRANCH-CLOSED-SET-ORDER@v2` (include `ExecutionIdempotencyScopeKind` and `StageIdempotencyKeyNarrowing`).
  >   - Add `BRANCH-EXECUTION-SCOPE-KIND-SPELLING-AND-WIDENING`, `BRANCH-EXECUTION-KEY-TRY-NEW-AND-WIDENING`, `BRANCH-KEY-NARROW-SAGA-RUN`, and `BRANCH-KEY-NARROW-EXECUTION`.
  >
  > ##### B. Built folder `protocol-products/merkle_commitment` (`packages/protocol-products/src/merkle_commitment/mod.rs`)
  >
  > - **Cross-references:** Unchanged (`[`boundary_wrappers::secret_wrapper`]`, `[`canonical_codec::field_frame`]`, `[`canonical_codec::evm_abi`]`).
  > - **`Requirements:` tags:** Version `CR-02@v2` → `CR-02@v3` and `XA-01@v2` → `XA-01@v3` (retain `EC-02@v2` and `SW-04@v2`).
  > - **Architectural surface additions:**
  >   - Narrowed non-zero `64`-byte `CommitmentSchemeId::CtMerkle512_4kV1` commitment value object `CtMerkle512Root` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`) holding private `bytes: [u8; MERKLE_ROOT_BYTE_LENGTH]`, constructed via `CtMerkle512Root::try_new(params: CtMerkle512RootConstructorParams) -> CtMerkle512RootTryNewReturn` (`Result<CtMerkle512Root, MerkleCommitmentError>`, refusing `[0_u8; MERKLE_ROOT_BYTE_LENGTH]` with `MerkleCommitmentError::AllZeroMerkleRoot { scheme_id: CommitmentSchemeId::CtMerkle512_4kV1 }`) or narrowed from a validated `MerkleRoot` via `MerkleRoot::into_narrowing(self) -> MerkleRootNarrowing`, and exposing `const fn scheme_id(&self) -> CommitmentSchemeId`, `const fn as_bytes(&self) -> &[u8; MERKLE_ROOT_BYTE_LENGTH]`, `const fn to_bytes(self) -> [u8; MERKLE_ROOT_BYTE_LENGTH]`, and infallible widening `const fn into_merkle_root(self) -> MerkleRoot`.
  >   - Closed consuming root-narrowing sum `MerkleRootNarrowing` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`) enumerating `CtMerkle512_4kV1(CtMerkle512Root)` and `Blake3Bao1k(MerkleRoot)`, returned by `MerkleRoot::into_narrowing(self) -> MerkleRootNarrowing` via one exhaustive consuming `match` on `self.scheme_id` checking nothing again.
  >   - Behind `#[cfg(any(test, feature = "test-support"))]`: `CtMerkle512RootConstructorParamsOverrides`, `build_ct_merkle_512_root_constructor_params`, and `build_ct_merkle_512_root`, plus exercising `CtMerkle512Root::try_new` in `packages/protocol-products/fuzz/fuzz_targets/merkle_commitment.rs`.
  > - **Branch contract updates:** Add `BRANCH-CT-MERKLE-512-ROOT-ALL-ZERO-REFUSED`, `BRANCH-CT-MERKLE-512-ROOT-VALID-AND-WIDENING`, `BRANCH-MERKLE-ROOT-NARROW-CT-MERKLE-512`, and `BRANCH-MERKLE-ROOT-NARROW-BLAKE3-BAO`.
  >
  > ##### C. Built folder `filesystem-port/error` (`packages/filesystem-port/src/error/mod.rs`)
  >
  > - **`Requirements:` tags:** Version `SI-05` → `SI-05@v2` and `PR-04` → `PR-04@v2`.
  > - **Architectural surface updates (retaining `try_new` boundary constructors alongside infallible constructors):**
  >   - Narrowed closed-set subsets `FilesystemIdentityHolderScope`, `FilesystemUnindexedHolderScope`, `FilesystemMutatingOperationKind`, `FilesystemPreCustodyDisposition`, `FilesystemPostCustodyDisposition`, and `FilesystemNonAmbiguousDisposition` (each with `ALL`, `name`, and total `const fn` widening).
  >   - Infallible `FilesystemStageErrorContext::new(params: FilesystemStageErrorContextNewParams) -> FilesystemStageErrorContext` over `FilesystemStageScopeContext` (`IdentityPartitioned`, `PlaintextCas` over `CtMerkle512Root`, `Ciphertext`, `Unindexed`) and `FilesystemStageOperationContext` (`ReadCommittedEntry`, `UnkeyedMutation`, `KeyedMutation` over `ExecutionStageIdempotencyKey`).
  >   - Infallible `FilesystemRecoveredInputs::from_stage_inputs(params: FilesystemStageRecoveredInputsParams) -> FilesystemRecoveredInputs` over 4-arm non-empty `FilesystemNonEmptyStageRecovery`.
  >   - Infallible `FilesystemError::new(params: FilesystemErrorNewParams) -> FilesystemError` over `FilesystemPreCustodyRefusalDetail`, `FilesystemSettledRefusalDetail` (note: use `ObservedSettlementOutcome` on `ReplayedFailure` per `XA-03@v3` / `classes.md`), and 5-arm `FilesystemTypedFailure`.
  >   - `test-support` builders `build_filesystem_stage_error_context_new_params`, `build_filesystem_stage_recovered_inputs_params`, and `build_filesystem_error_new_params`, plus `BRANCH-NARROWED-SUBSET-SPELLING-AND-WIDENING`, `BRANCH-STAGE-CONTEXT-INFALLIBLE-NEW`, `BRANCH-RECOVERED-INPUTS-FROM-STAGE-INPUTS`, `BRANCH-ERROR-INFALLIBLE-NEW`, `BRANCH-TEST-SUPPORT-BUILDERS-AND-PROPTEST-STRATEGIES@v2`, and `BRANCH-CLOSED-SET-ORDER@v2`.
  >
  > ##### D. Built folder `filesystem-port/port` (`packages/filesystem-port/src/port/mod.rs`)
  >
  > - **`Requirements:` tags:** Version `SI-05` → `SI-05@v2` and `PR-04` → `PR-04@v2`.
  > - **Branch contract updates:** Version `BRANCH-FRESH-INPUT-READ-MEMORY-ONLY-SECRET-FORM-REFUSED@v2` and `BRANCH-FRESH-INPUT-VALID-AND-RECOVERY-EXTRACTION@v2` replacing `FilesystemRecoveredInputs::try_new(...).ok()` with exhaustive `match` calling `FilesystemRecoveredInputs::from_stage_inputs`.
  >
  > ##### E. Plan-only folder `filesystem-port/call` (`packages/filesystem-port/src/call/mod.rs`)
  >
  > - Update `call_filesystem` architectural bullet and `BRANCH-CALL-*` `Dependency:` lines to narrow `payload.idempotency_key` via `StageIdempotencyKey::into_narrowing`, narrow `PlaintextCasStore` `MerkleRoot` via `MerkleRoot::into_narrowing`, and construct `FilesystemStageErrorContext` and `FilesystemError` infallibly via `FilesystemStageErrorContext::new` and `FilesystemError::new` with zero `try_new` calls in production code.

- **Blocks:** `packages/filesystem-port/src/error` (`filesystem-port/error`), `packages/filesystem-port/src/port` (`filesystem-port/port`), `packages/filesystem-port/src/call` (`filesystem-port/call`), `packages/filesystem-port/src/reconcile` (`filesystem-port/reconcile`), and `packages/filesystem-port/src/port_substitute` (`filesystem-port/port_substitute`)
- **Status:** `released`
- **Resolution:** Approved and released by owner.
