# `adapter-operator-escalation-ipc` unreachable `CallCancelled`

- **Kind:** proposed correction
- **Status:** `released` (released by `validate-discovery` `388736b8-ad52-4525-951f-b27784902297`)
- **Source:** Split from `docs/owner-queue/port-and-adapter-cancellation-defects.md` (Discovery 4; origin: `.agent/handoffs/archive/orchestrate@132e3d33.md`).
- **Required edit (coupled revision set: `{adapter-operator-escalation-ipc/error, adapter-operator-escalation-ipc/adapter}`):**
  - `packages/adapter-operator-escalation-ipc/src/error`: remove unreachable `IpcOperatorEscalationErrorKind::CallCancelled` (`ALL` `[Self; 14]` → `[Self; 13]`) and `IpcOperatorEscalationErrorCause::CallCancelled`; update `error/mod.rs` (bump affected `BRANCH-*@vN` / `REQ-ID@vN` tags, add `Coupled:` line), `interface.rs`, `identifiers.rs`, match arms, and tests.
  - `packages/adapter-operator-escalation-ipc/src/adapter`: remove `CallCancelled` claims from `adapter/mod.rs:111, 127, 169, 173` (state future-drop cancel safety instead; bump affected `BRANCH-*@vN` tags, add `Coupled:` line), and update any `adapter/` tests referencing `CallCancelled`.
- **Blocks:** `packages/adapter-operator-escalation-ipc/src/error`, `packages/adapter-operator-escalation-ipc/src/adapter`.
- **Resolution:** (pending `correction` -> `validate` -> doc commit -> coupled `revise`)
