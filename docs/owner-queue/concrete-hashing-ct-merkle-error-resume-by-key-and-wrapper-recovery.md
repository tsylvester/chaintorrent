# Proposed correction: add `CtMerkleError::ResumeByKeyUnsupported` and `CtMerkleSingleUseRecovery::UnconsumedWrapper` (`CR-02@v3`) to built `concrete-hashing-ct-merkle/error`

- **Kind:** proposed correction
- **Source:** `gen-ct-merkle-concrete` (`generate` on `packages/concrete-hashing-ct-merkle/src/concrete` in `.agent/worktrees/gen-ct-merkle-concrete`) and `corr-propose-ct-merkle-error-resume-by-key` (`correction` on the discovery report):

  > ### Discovery & Audit (`gen-ct-merkle-concrete` + `corr-propose-ct-merkle-error-resume-by-key`)
  >
  > 1. **`HashingInvocationEnvelope::ResumeByKey` refusal:** `packages/hashing-port/src/port/mod.rs` requires every `IHashingPort` concrete to refuse `HashingInvocationEnvelope::ResumeByKey` as a pre-effect `HashingDisposition::ValueRefusal` carrying a typed opaque member error, and `packages/hashing-port/src/call/mod.rs` (`BRANCH-CALL-RESUME-BY-KEY-PORT-REFUSAL-OR-FAIL-CLOSED` and consumer-contract runner) delegates `ResumeByKey` to `member.port.invoke(...)` so a conforming concrete surfaces its typed opaque member error under `ValueRefusal`. Built `packages/concrete-hashing-ct-merkle/src/error/mod.rs` (`CR-02@v2`, `EC-02@v2`) currently defines 34 variants on `CtMerkleError`, none of which represents refusing `HashingInvocationEnvelope::ResumeByKey`.
  > 2. **Bare `SingleUseWrapper` recovery on `HashingSingleUseInputProduct::commit_for_output_emission(self)`:** On `DigestBytes64` and `ExpandXof` over `HashingDigestSourceInput::SingleUseMaterial(product)`, `product.commit_for_output_emission()` consumes `product` by move and returns `Result<SingleUseCommitReceipt, SingleUseCommitError>` where `commit_error.into_unconsumed()` yields a bare `SingleUseWrapper`. Under `unwrap_used = "deny"` / `expect_used = "deny"` / `panic = "deny"`, adding `UnconsumedWrapper(SingleUseWrapper)` to `CtMerkleSingleUseRecovery` allows every `CtMerkleError` -> `HashingError` conversion in `concrete` to flow uniformly through `CtMerkleError::into_hashing_error`.
  >
  > ### Proposed Planning Update
  >
  > - **Planning documents (`docs/planning`), research areas (`docs/research`), `Cargo.toml`, and `src/lib.rs`:** None.
  > - **Coupled revision set:** No (uncoupled — `packages/concrete-hashing-ct-merkle/src/error` is the sole built folder requiring revision; `packages/concrete-hashing-ct-merkle/src/tree_engine` has zero `hashing-port` dependency and does not match exhaustively over `CtMerkleError`).
  > - **Built folder `packages/concrete-hashing-ct-merkle/src/error/mod.rs` updates:**
  >   - Cross-references: unchanged (`[`crate::declaration`]`, `[`boundary_wrappers::secret_wrapper`]`, `[`boundary_wrappers::single_use_wrapper`]`, `[`hashing_port::declaration`]`, `[`hashing_port::error`]`).
  >   - Version `Requirements:` `CR-02@v2` -> `CR-02@v3` (`EC-02@v2` unchanged).
  >   - Extend `CtMerkleSingleUseRecovery` with `UnconsumedWrapper(SingleUseWrapper)` (reusing `SingleUseWrapper` from `[`boundary_wrappers::single_use_wrapper`]`, zero shared prefix or suffix across all 5 variants).
  >   - Extend `CtMerkleError` with `ResumeByKeyUnsupported { operation: HashingOperationKind }` (reusing `HashingOperationKind` from `[`hashing_port::declaration`]`, zero shared prefix or suffix across all 35 variants, secret-free).
  >   - Version affected branch tags:
  >     - `BRANCH-CATEGORY-DECLARATION-AND-INPUT-DISCLOSURE` -> `BRANCH-CATEGORY-DECLARATION-AND-INPUT-DISCLOSURE@v2` (classifying `ResumeByKeyUnsupported { operation }` under `CtMerkleFailureCategory::InputOrDisclosure`);
  >     - `BRANCH-INTO-HASHING-ERROR-PRESERVES-SINGLE-USE-INPUT` -> `BRANCH-INTO-HASHING-ERROR-PRESERVES-SINGLE-USE-INPUT@v2` (moving `CtMerkleSingleUseRecovery::UnconsumedWrapper(wrapper)` into `vec![wrapper]` alongside `StageInput`, `DigestSource`, and `SingleUseProduct`);
  >     - `BRANCH-ERROR-SOURCE-DELEGATION-AND-LOCAL-NONE@v2` -> `BRANCH-ERROR-SOURCE-DELEGATION-AND-LOCAL-NONE@v3` (returning `None` on `ResumeByKeyUnsupported` and all other local variants);
  >     - `BRANCH-ERROR-DIAGNOSTICS-AND-EQUALITY-SECRET-FREE@v2` -> `BRANCH-ERROR-DIAGNOSTICS-AND-EQUALITY-SECRET-FREE@v3` (formatting `ResumeByKeyUnsupported` via `operation.name()`, delegating `Debug` and test-config constant-time `PartialEq` on `UnconsumedWrapper(wrapper)` to `SingleUseWrapper`).

- **Blocks:** `packages/concrete-hashing-ct-merkle/src/error`, `packages/concrete-hashing-ct-merkle/src/concrete`
- **Status:** `released`
- **Resolution:** approved and released by owner; awaiting `correction` -> `validate` -> `documentation:` commit -> `revise`.
