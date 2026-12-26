# Cancellation contract and implementation defects across ports and adapters

- **Kind:** discovery report
- **Status:** open
- **Source:** Preserved finding from `.agent/handoffs/archive/orchestrate@132e3d33.md`, verified on `HEAD` `96da3d2a`:
  > Cancellation defects: `clock-port` and `adapter-clock-os` work from `94ea06aa`; candidates in `payment-port/port`, `delivery-stage-port/port`, `seed-host-port/port`, `adapter-operator-escalation-ipc/{adapter,error}`, `adapter-at-rest-cipher-aes-gcm/adapter`, and `transport-port`.
  1. `packages/payment-port/src/port/{mod.rs:38, interface_trait.rs:560-577}`: claims cancellation/deadline expiry returns `PreEffectFailure`/`AmbiguousInFlightFailure`, but `IPaymentPort::{invoke, inspect_lock_status}` accept no cancellation token; dropping the future returns nothing and discards moved single-use inputs.
  2. `packages/delivery-stage-port/src/port/{mod.rs:102, interface.rs:360-376}`: same contract defect — no cancellation token on `IDeliveryStagePort`.
  3. `packages/seed-host-port/src/port/{mod.rs:50, interface.rs:568-575}`: same contract defect — no cancellation token on `ISeedHostPort::invoke`.
  4. `packages/adapter-operator-escalation-ipc/src/{adapter,error}/`: `error/interface.rs:240, 300` defines `CallCancelled` and `adapter/mod.rs:111, 127, 169, 173` documents returning it, but there are zero construction sites in `adapter/`.
  5. `packages/adapter-at-rest-cipher-aes-gcm/src/adapter/`: `adapter/mod.rs:63` claims cancellation returns `AtRestRecoverableInput` intact by move (impossible on future drop), and `crypto_and_ports.rs:218-243, 254-279` uses `tokio::task::spawn_blocking` whose detached `JoinHandle` keeps running on timeout/cancellation.
  6. `packages/transport-port/src/`: `port_substitute/substitute.rs:544-553` runs `invoke_synchronously` eagerly before returning `Box::pin(ready(outcome))` (mutating counts/faults/state before polling), and `error/interface.rs:144-145` / `port/mod.rs:36-37` declare `TransferCancelled` without any cancellation/shutdown token parameter on `ITransportPort::invoke`.
- **Blocks:** `packages/payment-port/src/port`, `packages/delivery-stage-port/src/port`, `packages/seed-host-port/src/port`, `packages/adapter-operator-escalation-ipc/src/{adapter,error}`, `packages/adapter-at-rest-cipher-aes-gcm/src/adapter`, `packages/transport-port/src/{port,port_substitute}` (does not block unrelated Wave 1 concrete or `plan-orchestrator` units).
- **Resolution:** (pending `validate-discovery`)
