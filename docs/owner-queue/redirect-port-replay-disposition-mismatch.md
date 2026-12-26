# `redirect-port` substitute vs `reconcile` replay disposition mismatch

- **Kind:** decision
- **Status:** open
- **Source:** Preserved finding from `.agent/handoffs/archive/orchestrate@132e3d33.md`, verified on `HEAD` `96da3d2a`:
  > Wrong failure dispositions in stage-port `reconcile` folders; `redirect-port` substitute replay dispositions disagree with `reconcile` for `CounterpartyStateOccupied` and `DeadlineElapsedUnfulfilled`. Leave the 4 shared failure dispositions and shared refusal list in `family-errors.md` unchanged.
  - **`validate-discovery` verdict (`da0dabb5-1098-4b0c-8761-f61509f38d0c`):** `owner decision` — `packages/redirect-port/src/reconcile` and `packages/redirect-port/src/port_substitute` conflict, and neither `family-errors.md` nor the planning documents specify which `RedirectReplayDisposition` maps to `CounterpartyStateOccupied` and `DeadlineElapsedUnfulfilled` (`NoEffectObserved` → `ValueRefusal`, `RevertedOnServiceState` → `SettledPostEffectFailure`, `family-errors.md` unchanged).
- **Question:** When `redirect-port` constructs a `ReplayedFailure` `RedirectError` from a settled `ObservedSettlementOutcome`, should `ObservedSettlementFactKind::CounterpartyStateOccupied` and `ObservedSettlementFactKind::DeadlineElapsedUnfulfilled` map to `RedirectReplayDisposition::ValueRefusal` or `RedirectReplayDisposition::SettledPostEffectFailure`?
  - **Option A (`ValueRefusal` — align `port_substitute` to `reconcile`):** Only `RevertedOnServiceState` replays as `SettledPostEffectFailure`. Single-folder revision in `packages/redirect-port/src/port_substitute` (`mod.rs` `@v4`, `invoke_post_custody.rs`, `invoke_store_helpers.rs`, tests).
  - **Option B (`SettledPostEffectFailure` — align `reconcile` to `port_substitute`):** Only `NoEffectObserved` (the sole variant releasing custody in `engine_reclaim.rs:124-129`) replays as `ValueRefusal`. Coupled revision across `packages/redirect-port/src/reconcile` (code/doc/tests, `@v2`) and `packages/redirect-port/src/port_substitute` (doc wording `@v4`, test `Covers:` tags).
- **Blocks:** `packages/redirect-port/src/reconcile`, `packages/redirect-port/src/port_substitute` (cross-referenced by `plan-orchestrator/completer`, no edits expected).
- **Resolution:** (awaiting owner decision)

