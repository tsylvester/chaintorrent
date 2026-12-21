# Proposed correction: add `WalletCompositionContractRefusal` / `LiveWalletRefusalDetail::CompositionContract` to `wallet-port/error`

- **Kind:** proposed correction
- **Source:** `val-wallet-call-r1` (`930fc185-3034-4144-a358-200b9c8dd3af`, `validate` on planned folder `packages/wallet-port/src/call` in `.agent/worktrees/gen-wallet-port-call`):

  > ### Routed Findings
  >
  > 1. **Missing typed family refusal detail for composition-contract `WalletCompositionRefusal` variants (`packages/wallet-port/src/call/mod.rs:85`, cross-referencing `packages/wallet-port/src/error/mod.rs:31` and `packages/wallet-port/src/declaration/mod.rs:86-94`) — non-detached — route: `fix` (`packages/wallet-port/src/error`, then `packages/wallet-port/src/call`), then follow-up `validate` on `packages/wallet-port/src/call`**
  >    - **Folder line:** `packages/wallet-port/src/call/mod.rs:85` maps `WalletCompositionRefusal` execution-scope (`ExecutionScopeUnsupported { actual_scope }`), call-bounds (`PlanCallBoundsExceedMemberCeiling { plan_bounds, member_bounds }`), cross-slot-relation (`MissingRequiredCrossSlotRelation { operation, missing_relation }`), output-inheritance (`MissingOutputInheritanceRule { operation, missing_rule }`), and refusal-kind admission (`UnknownRefusalKindName`, `UnknownRefusalKindWireCode`) variants onto `LiveWalletRefusalDetail::DeclarationValidation`.
  >    - **Cross-referenced / governing text failed:**
  >      - `packages/wallet-port/src/error/mod.rs:31`: `DeclarationValidation { error: Box<WalletDeclarationError> }`.
  >      - `packages/wallet-port/src/declaration/mod.rs:86-94`: `WalletDeclarationError` declares no variant for `ExecutionScopeUnsupported` on `IdempotencyScopeKind::SagaCompensation` or `SagaFinalizer` (both reachable through `WalletExecutionContext`'s `ExecutionStageIdempotencyKey`; `SagaRunScopeKeyRefused` covers `SagaRun` alone and `IdempotencyPrimitiveError::InvalidChildScopeKind` covers child-key derivation alone), no variant for a missing cross-slot relation or missing output-inheritance rule on a non-empty `WalletMemberDeclaration` (`EmptyRequiredDeclarationSet` is false on a non-empty declaration and drops `operation` and the missing item), and no `WalletDeclarationDomain` variant for `WalletAcceptanceRefusalKind`.
  >
  > ### Handoff
  >
  > #### 1. `packages/wallet-port/src/error` (built folder; zero coupled folders — `packages/wallet-port/src/port` performs zero exhaustive `match` over `LiveWalletRefusalDetail` or `WalletRefusalDetail`)
  >
  > Apply to `packages/wallet-port/src/error/mod.rs` (versions affected tags to `@v2` using only existing cross-references `crate::declaration` and `boundary_wrappers::idempotency_primitives`):
  > - Version `IW-07` -> `IW-07@v2` and `XA-04` -> `XA-04@v2` in `Requirements:`.
  > - Add `WalletCompositionContractRefusal` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `UnsupportedExecutionScope { actual_scope: IdempotencyScopeKind }`, `CallBoundsExceedMemberCeiling { plan_bounds: Box<WalletCallBounds>, member_bounds: Box<WalletCallBounds> }`, `MissingRequiredCrossSlotRelation { operation: WalletOperationKind, missing_relation: WalletCrossSlotRelation }`, `MissingOutputInheritanceRule { operation: WalletOperationKind, missing_rule: WalletOutputInheritanceRule }`, `UnknownAcceptanceRefusalKindName { unrecognized_name: String }`, `UnknownAcceptanceRefusalKindWireCode { wire_code: u8 }`) over [`crate::declaration`] and [`boundary_wrappers::idempotency_primitives`], and add `CompositionContract { violation: WalletCompositionContractRefusal }` to `LiveWalletRefusalDetail` and `WalletRefusalDetail` (`14` live variants + `ReplayedFailure`).
  > - Version `BRANCH-CLOSED-SET-ORDER` -> `BRANCH-CLOSED-SET-ORDER@v2`, `BRANCH-REFUSAL-DETAIL-WIDEN-AND-NARROW` -> `BRANCH-REFUSAL-DETAIL-WIDEN-AND-NARROW@v2`, and `BRANCH-SECRET-SAFE-DIAGNOSTIC-DISPLAY-AND-DEBUG` -> `BRANCH-SECRET-SAFE-DIAGNOSTIC-DISPLAY-AND-DEBUG@v2`.
  >
  > #### 2. `packages/wallet-port/src/call` (`fix` in `.agent/worktrees/gen-wallet-port-call` after `node: wallet-port/error` lands, then follow-up `validate`)
  >
  > Map `ExecutionScopeUnsupported`, `PlanCallBoundsExceedMemberCeiling`, `MissingRequiredCrossSlotRelation`, `MissingOutputInheritanceRule`, `UnknownRefusalKindName`, and `UnknownRefusalKindWireCode` 1-to-1 to `LiveWalletRefusalDetail::CompositionContract { violation: WalletCompositionContractRefusal::... }` (`CorrectRequestOrAccessScope`), preserving `input.presence_ticket` unconsumed by move.

- **Blocks:** `packages/wallet-port/src/error` (revision), `packages/wallet-port/src/call` (`.agent/worktrees/gen-wallet-port-call`), `packages/wallet-port/src/port_substitute`
- **Status:** `released`
- **Resolution:** released by the owner on 2026-12-21; pending the correction's commit.
