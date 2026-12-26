# `transport-port` unreachable `TransferCancelled` and eager `port_substitute` mutation

- **Kind:** proposed correction
- **Status:** `released` (released by `validate-discovery` `388736b8-ad52-4525-951f-b27784902297`)
- **Source:** Split from `docs/owner-queue/port-and-adapter-cancellation-defects.md` (Discovery 6; origin: `.agent/handoffs/archive/orchestrate@132e3d33.md`).
- **Required edit (coupled revision set: `{transport-port/error, transport-port/port, transport-port/port_substitute}`):**
  - `packages/transport-port/src/error`: remove `TransportInterruptionReason::TransferCancelled` (`ALL` becomes `[PeerDisconnected, CallDeadlineElapsed, NoReachableCandidatePeers]`, wire codes `1_u8..=3_u8`); update `error/mod.rs` (bump affected `BRANCH-*@vN` / `REQ-ID@vN` tags, add `Coupled:` line), `interface.rs`, `identifiers.rs`, mocks, and unit tests.
  - `packages/transport-port/src/port`: remove *"transfer cancellations"* from `port/mod.rs:36-37`, state drop-based cancel safety with zero pre-poll mutation, and add `Coupled:` line.
  - `packages/transport-port/src/port_substitute`: defer `self.invoke_synchronously(params, payload)` inside `Box::pin(async move { ... })` in `substitute.rs:544-553`; update `port_substitute/mod.rs` (replace `ready(outcome)` wording, bump affected `BRANCH-INVOKE-*@vN` tags, add `Coupled:` line); update `TransferCancelled` references in tests/mocks and add a drop-before-poll cancel-safety test.
- **Blocks:** `packages/transport-port/src/error`, `packages/transport-port/src/port`, `packages/transport-port/src/port_substitute`.
- **Resolution:** (pending `correction` -> `validate` -> doc commit -> coupled `revise`)
