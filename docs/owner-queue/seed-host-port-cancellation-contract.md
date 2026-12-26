# `seed-host-port/port` cancellation vs deadline wording

- **Kind:** proposed correction
- **Status:** `released` (released by `validate-discovery` `388736b8-ad52-4525-951f-b27784902297`)
- **Source:** Split from `docs/owner-queue/port-and-adapter-cancellation-defects.md` (Discovery 3; origin: `.agent/handoffs/archive/orchestrate@132e3d33.md`).
- **Required edit (single built folder, no coupled set):** Update `packages/seed-host-port/src/port/mod.rs:50` to separate deadline expiry (returning `SeedHostDisposition::PreEffectFailure` before in-flight custody and `SeedHostDisposition::AmbiguousInFlightFailure` while unsettled) from future-drop cancellation (dropping an unpolled or pending future returns no value, leaves zero effect and zero custody before in-flight custody, and leaves an unsettled in-flight record to lapse to reconciliation). No signature change to `ISeedHostPort`. Grounded in `families/bounded-calls.md`, `composition/family-port-acceptance-signatures.md`, `families/ports.md`, and `clock-port/src/port/mod.rs:32`.
- **Blocks:** `packages/seed-host-port/src/port`.
- **Resolution:** (pending `correction` -> `validate` -> documentation commit)
