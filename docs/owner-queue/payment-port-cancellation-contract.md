# `payment-port/port` cancellation vs deadline wording

- **Kind:** proposed correction
- **Status:** `released` (released by `validate-discovery` `388736b8-ad52-4525-951f-b27784902297`)
- **Source:** Split from `docs/owner-queue/port-and-adapter-cancellation-defects.md` (Discovery 1; origin: `.agent/handoffs/archive/orchestrate@132e3d33.md`).
- **Required edit (single built folder, no coupled set):** Update `packages/payment-port/src/port/mod.rs:38` to separate deadline expiry (returns `PaymentDisposition::PreEffectFailure` before in-flight custody and `PaymentDisposition::AmbiguousInFlightFailure` after in-flight custody) from future-drop cancellation (cancel-safe on drop: dropping an unpolled or pending future returns no value, leaves zero side effect and zero custody before in-flight custody, and leaves an already-custodied in-flight record to lapse to reconciliation). No signature change to `IPaymentPort`. Grounded in `families/bounded-calls.md`, `composition/family-port-acceptance-signatures.md`, `families/ports.md`, and `clock-port/src/port/mod.rs:32`.
- **Blocks:** `packages/payment-port/src/port`.
- **Resolution:** (pending `correction` -> `validate` -> documentation commit)
