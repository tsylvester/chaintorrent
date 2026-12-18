# Proposed correction: box `ChainFormsError` private representation (`< 128 B`, `CR-09@v2`, `LC-13@v2`) in `chain-forms-port/error` and add `tracing` dependency in `packages/chain-forms-port/Cargo.toml`

- **Kind:** proposed correction
- **Source:** `impl-chain-forms-port-port` (`implement` on `chain-forms-port/port` in `.agent/worktrees/impl-chain-forms-port-port`) and `corr-propose-chain-forms-port` (`correction` on the discovery report):

  > ### Discovery (`impl-chain-forms-port-port`)
  >
  > - **Discovery:** Built folder `chain-forms-port/error` (`packages/chain-forms-port/src/error/interface.rs`) stores `ChainFormsError`'s four private fields inline (`208 B >= 128 B`), triggering `-D clippy::result-large-err` across all 5 `IChainFormsPort` trait methods and `ChainFormsPortReturn` in `chain-forms-port/port`. In addition, `packages/chain-forms-port/Cargo.toml` lacks `tracing` under `[dependencies]`, which `chain-forms-port/call` requires for direct workspace instrumentation (`docs/agents/standards/code/instrumentation/required-instrumentation.md`).
  >
  > ### Proposed Planning Update (`corr-propose-chain-forms-port`)
  >
  > #### 1. Planning Documents (`docs/planning`) and Research Areas (`docs/research`)
  > - **`docs/planning` and `docs/research`:** None required.
  >
  > #### 2. Package Build Manifest and Package Root (`packages/chain-forms-port`)
  > - **`packages/chain-forms-port/Cargo.toml`:** Add `tracing = { version = "0.1", default-features = false, features = ["std"] }` under `[dependencies]` (pinned to `0.1.44` in `Cargo.lock`).
  > - **`packages/chain-forms-port/src/lib.rs`:** None required.
  > - **`chain-forms-port/declaration` and `chain-forms-port/acceptance`:** Audited compliant with `< 128 B` errors and `classes.md` infallible constructors; zero updates required.
  >
  > #### 3. Built Folder Update — `chain-forms-port/error` (`packages/chain-forms-port/src/error/mod.rs`)
  > - **Cross-references:** Unchanged.
  > - **`Requirements:` tags (versioned to `@v2`):** `CR-09@v2`, `LC-13@v2`.
  > - **Architectural surface and declarative rationale edit in `packages/chain-forms-port/src/error/mod.rs`:**
  >   - State declaratively under `ChainFormsError` that `ChainFormsError` boxes its four private fields (`disposition: ChainFormsDisposition`, `context: ChainFormsErrorContext`, `cause: ChainFormsErrorCause`, and `unconsumed_inputs: Vec<ChainFormsSingleUseInput>`) inside a uniquely owned private `Box<ChainFormsErrorInner>` (`inner: Box<ChainFormsErrorInner>`, `std::mem::size_of::<ChainFormsError>() == std::mem::size_of::<usize>()`).
  >   - Keeps `ChainFormsError` pointer-sized (`8` bytes on `64`-bit targets, strictly `< 128` bytes) so synchronous `Result<<Method>Output, ChainFormsError>` and `ChainFormsPortReturn` signatures across `IChainFormsPort` (`chain-forms-port/port`), `call_chain_forms` (`chain-forms-port/call`), and `ChainFormsProducerContractError` / `ChainFormsConsumerContractError` satisfy `-D clippy::result-large-err`.
  >   - Preserves unique ownership (`!Clone`, `!Copy`, `Send + Sync + 'static`, zero `Arc` or `Rc`) and every existing public constructor (`ChainFormsError::new(params: ChainFormsErrorParams) -> Self`), accessor, reference downcaster, by-value move extractor, trait implementation, and `test-support` builder signature unchanged.
  > - **Branch contract tags (`packages/chain-forms-port/src/error/mod.rs`):** Keep the 20 unaffected identifier, projection, cause-conversion, `ChainFormsSingleUseInput`, `Debug`/`Display`/`Error::source`, outer-equality, and `BRANCH-CLOSED-SET-ORDER` tags unchanged, and version the 9 `ChainFormsError` construction, borrow-inspection, reference-downcast, and by-value move-extraction branch tags to `@v2`:
  >   - `BRANCH-ERROR-NEW-WITHOUT-INPUT-RECOVERY@v2`
  >   - `BRANCH-ERROR-NEW-PRE-EFFECT-RECOVERED@v2`
  >   - `BRANCH-ERROR-INSPECT-CONTEXT-AND-INPUTS@v2`
  >   - `BRANCH-ERROR-CAUSE-INSPECT-MEMBER-SOURCE@v2`
  >   - `BRANCH-ERROR-CAUSE-INSPECT-REFUSAL-DETAIL@v2`
  >   - `BRANCH-ERROR-DOWNCAST-MEMBER-SOURCE-MATCH@v2`
  >   - `BRANCH-ERROR-DOWNCAST-MEMBER-SOURCE-MISMATCH-OR-REFUSAL@v2`
  >   - `BRANCH-ERROR-EXTRACT-UNCONSUMED-INPUTS-BY-MOVE@v2`
  >   - `BRANCH-ERROR-INTO-PARTS-BY-MOVE@v2`
  > - **Coupled revision set:** **No** (`Coupled:` line: none).

- **Blocks:** `packages/chain-forms-port/src/error` (`chain-forms-port/error`), `packages/chain-forms-port/src/port` (`chain-forms-port/port`), and `packages/chain-forms-port/src/call` (`chain-forms-port/call`)
- **Status:** `released`
- **Resolution:** released by owner; awaiting `correction` -> `validate` -> `documentation` commit.
