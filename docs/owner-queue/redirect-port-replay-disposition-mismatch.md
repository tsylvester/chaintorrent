# `redirect-port` substitute vs `reconcile` replay disposition mismatch

- **Kind:** discovery report
- **Status:** open
- **Source:** Preserved finding from `.agent/handoffs/archive/orchestrate@132e3d33.md`, verified on `HEAD` `96da3d2a`:
  > Wrong failure dispositions in stage-port `reconcile` folders; `redirect-port` substitute replay dispositions disagree with `reconcile` for `CounterpartyStateOccupied` and `DeadlineElapsedUnfulfilled`. Leave the 4 shared failure dispositions and shared refusal list in `family-errors.md` unchanged.
  - `packages/redirect-port/src/reconcile/outcomes_and_errors.rs:45-57` (`RedirectSettledObservedState::replay_disposition`) maps `CounterpartyStateOccupied` and `DeadlineElapsedUnfulfilled` to `RedirectReplayDisposition::ValueRefusal` (and only `RevertedOnServiceState` to `SettledPostEffectFailure`).
  - `packages/redirect-port/src/port_substitute/invoke_post_custody.rs:356-365` and `packages/redirect-port/src/port_substitute/invoke_store_helpers.rs:219-228` map `CounterpartyStateOccupied` and `DeadlineElapsedUnfulfilled` to `RedirectReplayDisposition::SettledPostEffectFailure` (and only `NoEffectObserved` to `ValueRefusal`).
- **Blocks:** `packages/redirect-port/src/reconcile`, `packages/redirect-port/src/port_substitute` (does not block unrelated Wave 1 concrete or `plan-orchestrator` units).
- **Resolution:** (pending `validate-discovery`)
