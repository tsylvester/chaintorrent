# Proposed correction: add infallible `AtRestCipherDeclaration::canonical_for_member` and `AtRestCipherError::new`, non-empty `AtRestRecoverableInput` sum, and `clock-port`-issued boundary timestamps across `at-rest-cipher-port/{declaration,error,port}`

- **Kind:** proposed correction
- **Source:** `val-r1-at-rest-cipher-call` (`validate` on `packages/at-rest-cipher-port/src/call` in `.agent/worktrees/impl-at-rest-cipher-port-call`) and `corr-propose-at-rest-cipher-port` (`correction` on the discovery report):

  > ### Discovery (`val-r1-at-rest-cipher-call`)
  >
  > 1. `at-rest-cipher-port/error` declares only fallible `AtRestCipherError::try_new` (with unnarrowed `SettlementOutcomeEnvelope` inside `AtRestCipherRefusalDetail::ReplayedFailure`) and `at-rest-cipher-port/declaration` declares fallible `AtRestCipherDeclaration::try_canonical_for_member(identifier)` and nullable-pair `AtRestRecoverableInput`, forcing `at-rest-cipher-port/call` (`dispatch.rs:117-124`, `mod.rs:433-451`) to invoke `try_new` in production code and discard `Err(_)` via `unreachable!`, violating `docs/agents/standards/code/composition/classes.md` and `docs/agents/standards/code/types/strict-typing.md`.
  > 2. `at-rest-cipher-port/port` carries no caller/adapter `clock-port`-issued timestamps on `AtRestCipherPayload` or `AtRestCipherOutput`, causing `at-rest-cipher-port/call` to read `std::time::Instant::now()` directly against the OS clock in violation of `docs/agents/standards/code/dependency-injection.md` and `docs/agents/standards/best-practices/resources-and-lifecycle/deterministic-core.md`.
  >
  > ### Proposed Planning Update (`corr-propose-at-rest-cipher-port`)
  >
  > - **Planning documents (`docs/planning`), research areas (`docs/research`), `Cargo.toml`, and `src/lib.rs`:** None (`ObservedSettlementOutcome` and `MIN_ISSUED_AT_UNIX_MILLIS` are already exported by `boundary_wrappers::idempotency_primitives`; `at-rest-cipher-port/acceptance` is unaffected).
  > - **Coupled revision set:** **Yes** — built folders `packages/at-rest-cipher-port/src/declaration`, `packages/at-rest-cipher-port/src/error`, and `packages/at-rest-cipher-port/src/port` change shared public types and signatures together and carry `Coupled:` lines naming the other two folders.
  >
  > #### A. `packages/at-rest-cipher-port/src/declaration/mod.rs` (`CR-07@v3`, `IW-05@v3`)
  > - `Coupled: [`crate::error`], [`crate::port`]`
  > - Replace nullable-pair `AtRestRecoverableInput` with a closed 3-arm non-empty move-only enum `AtRestRecoverableInput` (`CustodySubject(AtRestCustodySubject)`, `PairwiseSessionKey(SecretWrapper)`, `SubjectWithPairwise { subject: AtRestCustodySubject, pairwise_session_key: SecretWrapper }`) plus `AtRestRecoverableInputParts { pub subject: Option<AtRestCustodySubject>, pub pairwise_session_key: Option<SecretWrapper> }`, accessors `subject`, `pairwise_session_key`, `subject_form`, `pairwise_session_key_form`, `has_single_use_subject`, `into_parts`, and `test-support` builders `build_at_rest_recoverable_input`, `AtRestRecoverableInputPartsOverrides`, and `build_at_rest_recoverable_input_parts`.
  > - Replace fallible `AtRestCipherDeclaration::try_canonical_for_member` with infallible `AtRestCipherDeclaration::canonical_for_member(params: AtRestCanonicalDeclarationParams) -> AtRestCipherDeclaration` over `AtRestCanonicalDeclarationParams { pub identifier: AtRestCipherIdentifier }` (`AtRestCanonicalDeclarationParamsOverrides`, `build_at_rest_canonical_declaration_params`), retaining `AtRestCipherDeclaration::try_new` as the sole fallible boundary constructor.
  > - Branch updates: add `BRANCH-RECOVERABLE-INPUT-PROJECTIONS-AND-PARTS`; version `BRANCH-DECLARATION-TRY-NEW-AND-CANONICAL-VALID@v2`, `BRANCH-DEBUG-DISPLAY-SECRET-FREE-AND-ERROR-SOURCE@v2`, `BRANCH-TEST-CONSTANT-TIME-EQ@v2`, `BRANCH-DECLARATION-CONFORMANCE-SUCCESS@v2`, and `BRANCH-CLOSED-SET-ORDER@v2`.
  >
  > #### B. `packages/at-rest-cipher-port/src/error/mod.rs` (`CR-07@v2`)
  > - `Coupled: [`crate::declaration`], [`crate::port`]`
  > - Extend `AtRestReceiptSlot` (`ALL: [Self; 7]`) with `ClockTimestamp` (`"clock_timestamp"`).
  > - Narrow `AtRestCipherRefusalDetail::ReplayedFailure { outcome: ObservedSettlementOutcome }`.
  > - Narrow `AtRestRecoverableInputDescriptors` to a 3-arm `Copy` enum (`CustodySubject`, `PairwiseSessionKey`, `SubjectWithPairwise`) with `subject_form`, `pairwise_session_key_form`, `from_recoverable_input`, and `build_at_rest_recoverable_input_descriptors`.
  > - Add narrowed subsets `AtRestPreEffectDisposition` (`ValueRefusal`, `PreEffectFailure`), `AtRestPostEffectDisposition` (`SettledPostEffect`, `AmbiguousInFlight`), and `AtRestLiveRefusalDetail` (`ReceiptFormRefusal`, `UnselectedIdentifier`, `LiveLeaseConflict`, `KeyPayloadMismatch`, `AlreadyClaimedSingleUseOutput`), and add infallible `AtRestCipherError::new(params: AtRestCipherErrorNewParams) -> AtRestCipherError` over 5-arm `AtRestCipherTypedFailure` (`PreEffectMember`, `PostEffectMember`, `PreEffectRefusal`, `PostEffectRefusal`, `ReplayedSettlement`) with `test-support` builders.
  > - Remove `EmptyRecoverableInput` and `ReplayedFailureCarriesOutputProducts` from `AtRestCipherErrorValidationReason` and narrow `AtRestCipherErrorConstructorError` recovery to non-nullable `AtRestRecoverableInput`.
  > - Branch updates: add `BRANCH-NARROWED-DISPOSITION-AND-REFUSAL-WIDENING` and `BRANCH-ERROR-NEW-INFALLIBLE`; remove `BRANCH-ERROR-TRY-NEW-EMPTY-RECOVERABLE-INPUT` and `BRANCH-ERROR-TRY-NEW-REPLAYED-FAILURE-OUTPUT-PRODUCTS`; version `BRANCH-ERROR-IDENTIFIER-SPELLING@v2`, `BRANCH-ERROR-IDENTIFIER-ADMIT-KNOWN-NAME@v2`, `BRANCH-ERROR-IDENTIFIER-REFUSE-UNKNOWN-NAME@v2`, `BRANCH-CAUSE-AND-REFUSAL-KIND-PROJECTIONS@v2`, `BRANCH-ERROR-TRY-NEW-REPLAYED-FAILURE-WITH-RECOVERABLE-INPUT@v2`, `BRANCH-ERROR-TRY-NEW-DISPOSITION-FORBIDS-RECOVERABLE-INPUT@v2`, `BRANCH-ERROR-TRY-NEW-VALID@v2`, `BRANCH-ERROR-RECOVERABLE-INPUT-PRESENT-INSPECT-AND-EXTRACT@v2`, `BRANCH-ERROR-DEBUG-DISPLAY-SECRET-FREE-AND-DROP-ZEROIZE@v2`, `BRANCH-ERROR-OUTER-EQ-MATCH@v2`, `BRANCH-ERROR-OUTER-EQ-MISMATCH@v2`, and `BRANCH-CLOSED-SET-ORDER@v2`.
  >
  > #### C. `packages/at-rest-cipher-port/src/port/mod.rs` (`CR-07@v2`, `IW-05@v2`)
  > - `Coupled: [`crate::declaration`], [`crate::error`]`
  > - Add `pub call_started_at_unix_millis: u64` (`>= MIN_ISSUED_AT_UNIX_MILLIS`) to `AtRestCipherPayload` and `pub completed_at_unix_millis: u64` (`>= MIN_ISSUED_AT_UNIX_MILLIS`) to `AtRestSealOutput`, `AtRestOpenOutput`, and `AtRestEraseOutput` (with `AtRestCipherOutput::completed_at_unix_millis(&self) -> u64` and `Option<u64>` builder overrides).
  > - Expose total infallible `into_recoverable_input(self)` helpers across `AtRestSealInput`, `AtRestOpenInput`, `AtRestCipherInput`, `AtRestCipherInvocationEnvelope`, and `AtRestCipherPayload`.
  > - Add branch contract tags `BRANCH-PORT-INTO-RECOVERABLE-INPUT`, `BRANCH-PORT-OUTPUT-COMPLETED-TIMESTAMP`, and `BRANCH-PORT-DEBUG-AND-TEST-CONSTANT-TIME-EQ`.
  >
  > #### D. Downstream Uncommitted Follow-Up `fix` (`call` and `port_substitute`)
  > - After the coupled revision of `{declaration, error, port}` lands, dispatch `fix` on `packages/at-rest-cipher-port/src/call/mod.rs` and `packages/at-rest-cipher-port/src/port_substitute/mod.rs` to use `AtRestCipherDeclaration::canonical_for_member`, `into_recoverable_input`, infallible `AtRestCipherError::new`, and deterministic `completed_at_unix_millis.saturating_sub(call_started_at_unix_millis)` (`BRANCH-CALL-ZERO-START-TIMESTAMP-REFUSED` on `AtRestReceiptSlot::ClockTimestamp`) with zero OS clock reads.

- **Blocks:** `packages/at-rest-cipher-port/src/declaration`, `packages/at-rest-cipher-port/src/error`, `packages/at-rest-cipher-port/src/port`, `packages/at-rest-cipher-port/src/call`, `packages/at-rest-cipher-port/src/port_substitute`
- **Status:** `released`
- **Resolution:** approved and released by owner; awaiting `correction` -> `validate` -> `documentation:` commit -> coupled `revise` of `at-rest-cipher-port/{declaration,error,port}`.
