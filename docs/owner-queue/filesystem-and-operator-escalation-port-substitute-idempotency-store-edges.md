# Discovery: add `idempotency-store-port/{declaration,error,port,call}` dependencies to `filesystem-port/port_substitute` and `operator-escalation-port/port_substitute`

- **Kind:** proposed correction
- **Source:** `gen-filesystem-port-sub` (`generate` on `packages/filesystem-port/src/port_substitute`):

  > ### Discovery
  >
  > - Both `docs/planning/dependency-map/process-and-custody-ports.md` and `packages/filesystem-port/src/port_substitute/mod.rs` declare edges to `filesystem-port/reconcile` (`crate::reconcile`) and `idempotency-store-port/port_substitute` (`idempotency_store_port::port_substitute`) so `filesystem-port/port_substitute`'s reusable port-contract runner verifies crash-interrupted atomic temp-then-rename write reconciliation (`PR-04`) alongside holder-scoped principal-permission confinement (`SI-05`) and milestone exit obligations, while omitting `idempotency-store-port/declaration`, `idempotency-store-port/error`, `idempotency-store-port/port`, and `idempotency-store-port/call` (which `filesystem-port/reconcile` immediately above lists).
  > - Because `IdempotencyStorePortSubstitute` initializes empty `StageLeasesAndOutcomes` tables and `reconcile_filesystem_stage` calls `call_idempotency_store` solely for `ResumeStageByKey` and `SettleStageOutcome` (never `AcquireStageLease`), `filesystem-port/port_substitute` must invoke `call_idempotency_store` (`AcquireStageLease` and `ClaimSingleUseOutputs`) and construct/inspect types from `idempotency_store_port::{declaration,error,port,call}`, which cannot be imported without matching source-unit row `Depends on` entries and module-documentation cross-references (`operator-escalation-port/port_substitute` in the same table has the identical omission relative to `operator-escalation-port/reconcile`).
  >
  > ### Proposed planning update
  >
  > - **`docs/planning/dependency-map/process-and-custody-ports.md`:** Add `idempotency-store-port/declaration`, `idempotency-store-port/error`, `idempotency-store-port/port`, and `idempotency-store-port/call` to the `Depends on` cells of `filesystem-port/port_substitute` and `operator-escalation-port/port_substitute` (matching `seed-host-port/port_substitute` in `ledger-and-swarm-ports.md`).
  > - **`packages/filesystem-port/src/port_substitute/mod.rs` and `packages/operator-escalation-port/src/port_substitute/mod.rs`:** Update module-documentation cross-references to include `[`idempotency_store_port::declaration`]`, `[`idempotency_store_port::error`]`, `[`idempotency_store_port::port`]`, and `[`idempotency_store_port::call`]` alongside `[`idempotency_store_port::port_substitute`]`.

- **Blocks:** `packages/filesystem-port/src/port_substitute` (`filesystem-port/port_substitute`) and `packages/operator-escalation-port/src/port_substitute` (`operator-escalation-port/port_substitute`)
- **Status:** `released`
- **Resolution:** released by owner; awaiting `correction` -> `validate` -> `planning-document` and `documentation` commits.
